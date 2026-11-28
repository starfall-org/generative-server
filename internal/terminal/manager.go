package terminal

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/starfall-org/generative-server/internal/terminal/terminalid"
)

const (
	MaxBufferBytes  = 256 << 10
	MaxReadBytes    = 64 << 10
	MaxCommandBytes = 16 << 10
	MaxTerminals    = 8
	MaxWaitMS       = 3000
	IdleTimeout     = 30 * time.Minute
	inputQueueSize  = 16
)

var (
	ErrInvalidID    = errors.New("invalid terminal_id")
	ErrNotFound     = errors.New("terminal not found or already closed")
	ErrInvalidInput = errors.New("empty or oversized terminal input")
	ErrInvalidSize  = errors.New("invalid terminal dimensions")
	ErrInputFull    = errors.New("terminal input buffer is full")
)

type Manager struct {
	mu        sync.Mutex
	terms     map[string]*terminal
	home      string
	browseDir string
	stopped   bool
}
type terminal struct {
	id        string
	pwd       string
	workspace *Workspace
	cmd       *exec.Cmd
	pty       io.ReadWriteCloser
	executeMu sync.Mutex
	mu        sync.Mutex
	output    []byte
	floor     uint64
	next      uint64
	running   bool
	closing   bool
	exitCode  *int
	updates   chan struct{}
	input     chan inputWrite
	done      chan struct{}
	readDone  chan struct{}
	lastUse   time.Time
}
type inputWrite struct {
	data   []byte
	result chan writeResult
}
type writeResult struct {
	offset uint64
	err    error
}

type ReadResult struct {
	Type       string `json:"type"`
	TerminalID string `json:"terminal_id"`
	Offset     uint64 `json:"offset"`
	NextOffset uint64 `json:"next_offset"`
	Truncated  bool   `json:"truncated"`
	Running    bool   `json:"running"`
	ExitCode   *int   `json:"exit_code,omitempty"`
	Text       string `json:"text"`
	DataBase64 string `json:"data_base64"`
}
type Descriptor struct {
	ID        string     `json:"terminal_id"`
	Running   bool       `json:"running"`
	Offset    uint64     `json:"next_offset"`
	PWD       string     `json:"pwd"`
	Workspace *Workspace `json:"workspace"`
}

func (m *Manager) get(id string) (*terminal, error) {
	if id == "" || len(id) > 128 {
		return nil, ErrInvalidID
	}
	m.mu.Lock()
	t := m.terms[id]
	m.mu.Unlock()
	if t == nil {
		return nil, ErrNotFound
	}
	t.mu.Lock()
	t.lastUse = time.Now()
	t.mu.Unlock()
	return t, nil
}
func (m *Manager) Create(rows, cols int, pwd string) (Descriptor, error) {
	if rows == 0 {
		rows = 24
	}
	if cols == 0 {
		cols = 80
	}
	if !validSize(rows, cols) {
		return Descriptor{}, ErrInvalidSize
	}
	var workspace *Workspace
	if pwd == "" {
		pwd = m.home
	} else {
		selected, err := resolveWorkspace(pwd)
		if err != nil {
			return Descriptor{}, err
		}
		pwd, workspace = selected.PWD, &selected
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return Descriptor{}, errors.New("terminal manager stopped")
	}
	// Reap old idle terminals before enforcing the quota.
	for id, t := range m.terms {
		t.mu.Lock()
		stale := !t.running && time.Since(t.lastUse) > IdleTimeout
		t.mu.Unlock()
		if stale {
			delete(m.terms, id)
			go t.close()
		}
	}
	if len(m.terms) >= MaxTerminals {
		return Descriptor{}, fmt.Errorf("terminal capacity reached (%d)", MaxTerminals)
	}
	id, err := terminalid.New()
	if err != nil {
		return Descriptor{}, err
	}
	cmd, stream, err := startShell(pwd, rows, cols)
	if err != nil {
		return Descriptor{}, err
	}
	t := &terminal{
		id: id, pwd: pwd, workspace: workspace, cmd: cmd, pty: stream,
		updates: make(chan struct{}), input: make(chan inputWrite, inputQueueSize),
		done: make(chan struct{}), readDone: make(chan struct{}), running: true, lastUse: time.Now(),
	}
	m.terms[id] = t
	go t.readLoop()
	go t.writeLoop()
	go t.waitLoop()
	return Descriptor{ID: id, PWD: pwd, Workspace: workspace, Running: true}, nil
}
func (t *terminal) notifyLocked() {
	close(t.updates)
	t.updates = make(chan struct{})
}
func (t *terminal) readLoop() {
	defer close(t.readDone)
	buf := make([]byte, 8192)
	for {
		n, err := t.pty.Read(buf)
		if n > 0 {
			t.mu.Lock()
			t.output = append(t.output, buf[:n]...)
			t.next += uint64(n)
			if len(t.output) > MaxBufferBytes {
				dropped := len(t.output) - MaxBufferBytes
				copy(t.output, t.output[dropped:])
				t.output = t.output[:MaxBufferBytes]
				t.floor += uint64(dropped)
			}
			t.notifyLocked()
			t.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}
func (t *terminal) waitLoop() {
	err := t.cmd.Wait()
	// On Unix PTYs the reader normally drains all trailing output and sees EIO.
	// Allow it to do so before closing the master; Windows pipe mode may need
	// an explicit close to unblock the reader.
	select {
	case <-t.readDone:
	case <-time.After(150 * time.Millisecond):
	}
	_ = t.pty.Close()
	<-t.readDone
	t.mu.Lock()
	code := 0
	if err != nil {
		if t.cmd.ProcessState != nil {
			code = t.cmd.ProcessState.ExitCode()
		} else {
			code = -1
		}
	}
	t.exitCode = &code
	t.running = false
	t.notifyLocked()
	t.mu.Unlock()
	close(t.done)
}
func (t *terminal) snapshot(offset uint64, maxBytes int) (ReadResult, <-chan struct{}) {
	t.mu.Lock()
	result := ReadResult{Type: "terminal_output", TerminalID: t.id, Running: t.running, ExitCode: t.exitCode}
	if offset < t.floor {
		result.Truncated = true
		offset = t.floor
	}
	if offset > t.next {
		offset = t.next
	}
	pos := int(offset - t.floor)
	length := len(t.output) - pos
	if length > maxBytes {
		length = maxBytes
	}
	data := append([]byte(nil), t.output[pos:pos+length]...)
	updates := t.updates
	t.mu.Unlock()
	result.Offset = offset
	result.NextOffset = offset + uint64(length)
	result.Text = strings.ToValidUTF8(string(data), "\uFFFD")
	result.DataBase64 = base64.StdEncoding.EncodeToString(data)
	return result, updates
}
func (t *terminal) Read(offset uint64, maxBytes, waitMS int) ReadResult {
	if maxBytes <= 0 {
		maxBytes = MaxReadBytes
	}
	if maxBytes > MaxReadBytes {
		maxBytes = MaxReadBytes
	}
	if waitMS < 0 {
		waitMS = 0
	}
	if waitMS > MaxWaitMS {
		waitMS = MaxWaitMS
	}
	result, updates := t.snapshot(offset, maxBytes)
	if waitMS == 0 || !result.Running || result.Truncated || result.NextOffset > offset {
		return result
	}
	timer := time.NewTimer(time.Duration(waitMS) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-updates:
	case <-timer.C:
	}
	result, _ = t.snapshot(offset, maxBytes)
	return result
}

func validSize(rows, cols int) bool {
	return rows >= 10 && rows <= 200 && cols >= 20 && cols <= 400
}

func (t *terminal) queueWrite(input inputWrite) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.running || t.closing {
		return ErrNotFound
	}
	select {
	case t.input <- input:
		return nil
	default:
		return ErrInputFull
	}
}

func (t *terminal) writeLoop() {
	for {
		select {
		case <-t.done:
			return
		case input := <-t.input:
			t.mu.Lock()
			offset, active := t.next, t.running && !t.closing
			t.mu.Unlock()
			if !active {
				return
			}
			n, err := t.pty.Write(input.data)
			if err == nil && n != len(input.data) {
				err = io.ErrShortWrite
			}
			if input.result != nil {
				input.result <- writeResult{offset: offset, err: err}
			}
		}
	}
}

func (m *Manager) Input(id string, data []byte) error {
	if len(data) == 0 || len(data) > MaxCommandBytes {
		return ErrInvalidInput
	}
	t, err := m.get(id)
	if err != nil {
		return err
	}
	return t.queueWrite(inputWrite{data: append([]byte(nil), data...)})
}

func (m *Manager) Resize(id string, rows, cols int) error {
	if !validSize(rows, cols) {
		return ErrInvalidSize
	}
	t, err := m.get(id)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.running || t.closing {
		return ErrNotFound
	}
	return resizeShell(t.pty, rows, cols)
}

type OutputStream struct{ terminal *terminal }

func (m *Manager) Output(id string) (OutputStream, error) {
	t, err := m.get(id)
	return OutputStream{terminal: t}, err
}

func (s OutputStream) Next(ctx context.Context, offset uint64) (ReadResult, error) {
	for ctx.Err() == nil {
		result, updates := s.terminal.snapshot(offset, MaxReadBytes)
		if result.DataBase64 != "" || result.Truncated {
			return result, nil
		}
		if !result.Running {
			result.Type = "terminal_exit"
			return result, nil
		}
		offset = result.NextOffset
		select {
		case <-updates:
		case <-ctx.Done():
		}
	}
	return ReadResult{}, ctx.Err()
}

func (m *Manager) Execute(id, command string, waitMS int) (ReadResult, error) {
	if command == "" || len(command) > MaxCommandBytes || !utf8.ValidString(command) || strings.ContainsRune(command, '\x00') {
		return ReadResult{}, errors.New("invalid or oversized terminal command")
	}
	t, err := m.get(id)
	if err != nil {
		return ReadResult{}, err
	}
	t.executeMu.Lock()
	defer t.executeMu.Unlock()
	resultCh := make(chan writeResult, 1)
	if err = t.queueWrite(inputWrite{data: []byte(command + "\n"), result: resultCh}); err != nil {
		return ReadResult{}, err
	}
	var write writeResult
	select {
	case write = <-resultCh:
	case <-t.done:
		select {
		case write = <-resultCh:
		default:
			return ReadResult{}, ErrNotFound
		}
	}
	if write.err != nil {
		return ReadResult{}, errors.New("terminal write failed")
	}
	result := t.Read(write.offset, MaxReadBytes, waitMS)
	result.Type = "terminal_executed"
	return result, nil
}
func (m *Manager) Read(id string, offset uint64, maxBytes, waitMS int) (ReadResult, error) {
	t, err := m.get(id)
	if err != nil {
		return ReadResult{}, err
	}
	return t.Read(offset, maxBytes, waitMS), nil
}
func (m *Manager) List() []Descriptor {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]Descriptor, 0, len(m.terms))
	for _, t := range m.terms {
		t.mu.Lock()
		res = append(res, Descriptor{ID: t.id, PWD: t.pwd, Workspace: t.workspace, Running: t.running, Offset: t.next})
		t.mu.Unlock()
	}
	return res
}
func (t *terminal) close() {
	t.mu.Lock()
	t.closing = true
	running := t.running
	t.mu.Unlock()
	if running {
		stopShell(t.cmd)
	}
	_ = t.pty.Close()
	select {
	case <-t.done:
	case <-time.After(2 * time.Second):
	}
}
func (m *Manager) Close(id string) error {
	m.mu.Lock()
	t := m.terms[id]
	if t != nil {
		delete(m.terms, id)
	}
	m.mu.Unlock()
	if t == nil {
		return ErrNotFound
	}
	t.close()
	return nil
}
func (m *Manager) CloseAll() {
	m.mu.Lock()
	m.stopped = true
	terms := m.terms
	m.terms = make(map[string]*terminal)
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, t := range terms {
		wg.Add(1)
		go func(t *terminal) { defer wg.Done(); t.close() }(t)
	}
	wg.Wait()
}
