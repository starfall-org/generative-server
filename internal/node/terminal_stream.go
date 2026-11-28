package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/starfall-org/generative-server/internal/rpc"
	"github.com/starfall-org/generative-server/internal/terminal"
)

const terminalHeartbeat = 15 * time.Second

type terminalStreamFrame struct {
	StreamID string `json:"stream_id"`
	terminal.ReadResult
}

type terminalAttachment struct {
	cancel context.CancelFunc
}

type terminalPeerStreams struct {
	node   *Node
	owner  string
	ctx    context.Context
	send   func(terminalStreamFrame) error
	mu     sync.Mutex
	active map[string]*terminalAttachment
}

func (s *terminalPeerStreams) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, attach := range s.active {
		attach.cancel()
		delete(s.active, id)
	}
}

// The caller sends the reply before starting output so clients can register the stream ID.
func (s *terminalPeerStreams) handle(req rpc.Request) (*rpc.Reply, func()) {
	if req.Op != "terminal.attach" && req.Op != "terminal.detach" {
		return nil, nil
	}
	fail := func(code, message string) (*rpc.Reply, func()) {
		return &rpc.Reply{ID: req.ID, Error: &rpc.Error{Code: code, Message: message}}, nil
	}
	if !s.node.paired(s.owner) {
		return fail("unauthorized", "Authentication required")
	}
	if s.node.Terminals == nil {
		return fail("forbidden", "Native capability is disabled")
	}
	var data struct {
		ID     string `json:"terminal_id"`
		Offset uint64 `json:"offset"`
	}
	if req.ID == "" || len(req.ID) > 128 || req.SessionID != "" ||
		json.Unmarshal(req.Data, &data) != nil || data.ID == "" || len(data.ID) > 128 {
		return fail("invalid_request", "Invalid terminal stream request")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if req.Op == "terminal.detach" {
		if attach := s.active[data.ID]; attach != nil {
			attach.cancel()
			delete(s.active, data.ID)
		}
		return &rpc.Reply{ID: req.ID, OK: true, Data: map[string]string{
			"type": "terminal_detached", "terminal_id": data.ID,
		}}, nil
	}
	if s.active[data.ID] != nil {
		return fail("conflict", "Terminal is already attached on this connection")
	}
	if len(s.active) >= terminal.MaxTerminals {
		return fail("resource_exhausted", "Terminal attachment limit reached")
	}
	output, err := s.node.Terminals.Output(data.ID)
	if err != nil {
		return fail("not_found", "Terminal not found")
	}
	ctx, cancel := context.WithCancel(s.ctx)
	attach := &terminalAttachment{cancel: cancel}
	if s.active == nil {
		s.active = make(map[string]*terminalAttachment)
	}
	s.active[data.ID] = attach
	return &rpc.Reply{ID: req.ID, OK: true, Data: map[string]string{
		"type": "terminal_attached", "terminal_id": data.ID, "stream_id": req.ID,
	}}, func() {
		defer func() {
			cancel()
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.active[data.ID] == attach {
				delete(s.active, data.ID)
			}
		}()
		forwardTerminal(ctx, output, data.Offset, func() bool {
			return s.node.paired(s.owner)
		}, nil, func(result terminal.ReadResult) error {
			return s.send(terminalStreamFrame{StreamID: req.ID, ReadResult: result})
		})
	}
}

func forwardTerminal(ctx context.Context, output terminal.OutputStream, offset uint64,
	authorized func() bool, heartbeat func() error, send func(terminal.ReadResult) error,
) {
	for ctx.Err() == nil && authorized() {
		wait, cancel := context.WithTimeout(ctx, terminalHeartbeat)
		result, err := output.Next(wait, offset)
		cancel()
		if ctx.Err() != nil || !authorized() {
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			if heartbeat != nil && heartbeat() != nil {
				return
			}
			continue
		}
		if err != nil || send(result) != nil || result.Type == "terminal_exit" {
			return
		}
		offset = result.NextOffset
	}
}

func (n *Node) terminalEventsHTTP(w http.ResponseWriter, r *http.Request) {
	owner := n.bearer(r)
	if owner == "" {
		rpcHTTPError(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}
	if n.Terminals == nil {
		rpcHTTPError(w, http.StatusForbidden, "forbidden", "Native capability is disabled")
		return
	}
	cursor := r.URL.Query().Get("offset")
	if cursor == "" {
		cursor = r.Header.Get("Last-Event-ID")
	}
	var offset uint64
	if cursor != "" {
		var err error
		offset, err = strconv.ParseUint(cursor, 10, 64)
		if err != nil {
			rpcHTTPError(w, http.StatusBadRequest, "invalid_request", "Invalid terminal offset")
			return
		}
	}
	output, err := n.Terminals.Output(r.URL.Query().Get("terminal_id"))
	if errors.Is(err, terminal.ErrInvalidID) {
		rpcHTTPError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err != nil {
		rpcHTTPError(w, http.StatusNotFound, "not_found", "Terminal not found")
		return
	}

	controller := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	write := func(message string) error {
		_ = controller.SetWriteDeadline(time.Now().Add(20 * time.Second))
		if _, err := fmt.Fprint(w, message); err != nil {
			return err
		}
		return controller.Flush()
	}
	heartbeat := func() error { return write(": heartbeat\n\n") }
	if n.bearer(r) != owner || heartbeat() != nil {
		return
	}
	forwardTerminal(r.Context(), output, offset, func() bool {
		return n.bearer(r) == owner
	}, heartbeat, func(result terminal.ReadResult) error {
		b, err := json.Marshal(result)
		if err != nil {
			return err
		}
		return write(fmt.Sprintf("event: %s\nid: %d\ndata: %s\n\n", result.Type, result.NextOffset, b))
	})
}
