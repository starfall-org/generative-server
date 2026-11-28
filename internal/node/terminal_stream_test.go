package node

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/starfall-org/generative-server/internal/rpc"
	"github.com/starfall-org/generative-server/internal/terminal"
)

func TestTerminalWebSocketAndHTTPOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses Unix PTY input")
	}
	n, err := New(Config{IdentityDir: t.TempDir(), DataDir: filepath.Join(t.TempDir(), "data"), EnableTerminal: true})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	invite, err := n.IssueTicket()
	if err != nil {
		t.Fatal(err)
	}
	owner, secret, err := n.pairWithTicket(invite.Ticket, "")
	if err != nil {
		t.Fatal(err)
	}
	token, err := n.issueAPIToken(owner)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(n.HTTPHandler())
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/v1/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	send := func(value any) {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err = ws.Write(ctx, websocket.MessageText, data); err != nil {
			t.Fatal(err)
		}
	}
	read := func() []byte {
		t.Helper()
		_, data, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	send(Message{Type: "auth", ClientID: owner, Secret: secret})
	if data := read(); !bytes.Contains(data, []byte(`"type":"paired"`)) {
		t.Fatalf("WebSocket authentication: %s", data)
	}
	send(rpc.Request{ID: "create", Op: "terminal.create"})
	var created struct {
		OK   bool
		Data terminal.Descriptor
	}
	if data := read(); json.Unmarshal(data, &created) != nil || !created.OK || created.Data.ID == "" {
		t.Fatalf("create: %s", data)
	}
	id := created.Data.ID
	payload := func(offset uint64) json.RawMessage {
		raw, _ := json.Marshal(map[string]any{"terminal_id": id, "offset": offset})
		return raw
	}
	wsReply := func(id string, allowEvents bool) {
		t.Helper()
		for {
			data := read()
			var reply rpc.Reply
			if json.Unmarshal(data, &reply) == nil && reply.ID == id && reply.OK {
				return
			}
			var output terminalStreamFrame
			if !allowEvents || json.Unmarshal(data, &output) != nil || output.StreamID == "" {
				t.Fatalf("reply for %s: %s", id, data)
			}
		}
	}
	send(rpc.Request{ID: "first", Op: "terminal.attach", Data: payload(0)})
	wsReply("first", false)

	url := server.URL + "/v1/terminal/events?terminal_id=" + id
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous terminal stream: %d", response.StatusCode)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err = server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("terminal SSE: %d %s", response.StatusCode, response.Header.Get("Content-Type"))
	}
	scanner := bufio.NewScanner(response.Body)
	scanner.Buffer(make([]byte, 8192), 1<<20)
	nextSSE := func() terminal.ReadResult {
		t.Helper()
		for scanner.Scan() {
			line, ok := strings.CutPrefix(scanner.Text(), "data: ")
			if !ok {
				continue
			}
			var output terminal.ReadResult
			if json.Unmarshal([]byte(line), &output) != nil {
				t.Fatalf("terminal SSE payload: %s", line)
			}
			return output
		}
		t.Fatalf("terminal SSE ended: %v", scanner.Err())
		return terminal.ReadResult{}
	}
	nextWS := func(streamID string) terminal.ReadResult {
		t.Helper()
		for {
			data := read()
			var frame terminalStreamFrame
			if json.Unmarshal(data, &frame) != nil || frame.StreamID == "" || frame.TerminalID != id {
				t.Fatalf("terminal frame: %s", data)
			}
			if frame.StreamID == streamID {
				return frame.ReadResult
			}
		}
	}
	until := func(next func() terminal.ReadResult, marker string) uint64 {
		t.Helper()
		var output strings.Builder
		for {
			result := next()
			if result.Type == "terminal_exit" {
				t.Fatalf("terminal exited before %q", marker)
			}
			output.WriteString(result.Text)
			if strings.Contains(output.String(), marker) {
				return result.NextOffset
			}
		}
	}
	input := func(id, command string) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"terminal_id": created.Data.ID, "data_base64": []byte(command + "\r")})
		send(rpc.Request{ID: id, Op: "terminal.input", Data: raw})
	}
	// Use the non-streaming RPC here so the WebSocket reply reader never consumes output under test.
	raw, _ := json.Marshal(map[string]any{"terminal_id": id, "data_base64": []byte("printf '%s%s\\n' 'LIVE' '_FIRST'\r")})
	if reply := n.rpc.Dispatch(owner, rpc.Request{ID: "input1", Op: "terminal.input", Data: raw}); !reply.OK {
		t.Fatalf("input: %+v", reply)
	}
	offset := until(func() terminal.ReadResult { return nextWS("first") }, "LIVE_FIRST")
	until(nextSSE, "LIVE_FIRST")

	send(rpc.Request{ID: "detach", Op: "terminal.detach", Data: payload(0)})
	wsReply("detach", true)
	input("input2", "printf '%s%s\\n' 'LIVE' '_SECOND'")
	wsReply("input2", true)
	send(rpc.Request{ID: "second", Op: "terminal.attach", Data: payload(offset)})
	wsReply("second", true)
	until(func() terminal.ReadResult { return nextWS("second") }, "LIVE_SECOND")
	until(nextSSE, "LIVE_SECOND")

	if reply := n.rpc.Dispatch(owner, rpc.Request{ID: "delete", Op: "terminal.delete", Data: payload(0)}); !reply.OK {
		t.Fatalf("delete: %+v", reply)
	}
	for _, next := range []func() terminal.ReadResult{nextSSE, func() terminal.ReadResult { return nextWS("second") }} {
		for {
			output := next()
			if output.Type == "terminal_exit" {
				if output.Running || output.ExitCode == nil {
					t.Fatalf("exit: %+v", output)
				}
				break
			}
		}
	}
	if len(n.Terminals.List()) != 0 {
		t.Fatal("deleted terminal still listed")
	}
}
