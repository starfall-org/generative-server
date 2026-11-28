package node

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/starfall-org/generative-server/internal/rpc"
	"github.com/starfall-org/generative-server/internal/terminal"
)

func TestV5OptionalOperationsHTTP(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		name := "terminal_disabled"
		if enabled {
			name = "terminal_enabled"
		}
		t.Run(name, func(t *testing.T) {
			browseDir := t.TempDir()
			project := filepath.Join(browseDir, "project")
			if err := os.Mkdir(project, 0700); err != nil {
				t.Fatal(err)
			}
			n, err := New(Config{IdentityDir: t.TempDir(), DataDir: t.TempDir() + "/data", EnableTerminal: enabled, TerminalCWD: browseDir})
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			srv := httptest.NewServer(n.HTTPHandler())
			defer srv.Close()
			call := func(token string, req rpc.Request) rpc.Reply {
				t.Helper()
				b, err := json.Marshal(req)
				if err != nil {
					t.Fatal(err)
				}
				r, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/rpc", bytes.NewReader(b))
				if err != nil {
					t.Fatal(err)
				}
				if token != "" {
					r.Header.Set("Authorization", "Bearer "+token)
				}
				res, err := srv.Client().Do(r)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				var reply rpc.Reply
				if err = json.NewDecoder(res.Body).Decode(&reply); err != nil {
					t.Fatal(err)
				}
				return reply
			}
			pair := func() string {
				t.Helper()
				invite, err := n.IssueTicket()
				if err != nil {
					t.Fatal(err)
				}
				owner, _, err := n.pairWithTicket(invite.Ticket, "")
				if err != nil {
					t.Fatal(err)
				}
				token, err := n.issueAPIToken(owner)
				if err != nil {
					t.Fatal(err)
				}
				return token
			}
			list := rpc.Request{ID: "list", Op: "tools.list"}
			workspaces := rpc.Request{ID: "workspaces", Op: "workspace.list"}
			if reply := call("", list); reply.Error == nil || reply.Error.Code != "unauthorized" {
				t.Fatalf("anonymous tool catalog: %+v", reply)
			}
			if reply := call("", workspaces); reply.Error == nil || reply.Error.Code != "unauthorized" {
				t.Fatalf("anonymous workspace listing: %+v", reply)
			}

			token := pair()
			reply := call(token, rpc.Request{ID: "capabilities", Op: "capabilities.get"})
			if !reply.OK {
				t.Fatalf("capabilities: %+v", reply.Error)
			}
			var caps struct {
				Operations []string
				Features   struct {
					Attachments bool
					Negotiation struct {
						Upload map[string]int `json:"attachment_upload"`
					}
				} `json:"chat_features"`
			}
			b, _ := json.Marshal(reply.Data)
			if err := json.Unmarshal(b, &caps); err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(caps.Operations, list.Op) || !slices.Contains(caps.Operations, "attachment.upload_chunk") ||
				slices.Contains(caps.Operations, workspaces.Op) != enabled ||
				!caps.Features.Attachments || !reflect.DeepEqual(caps.Features.Negotiation.Upload, map[string]int{
				"version": 1, "max_files": 20, "max_file_bytes": 8 << 20, "max_total_bytes": 16 << 20,
			}) {
				t.Fatalf("capabilities: %s", b)
			}
			reply = call(token, list)
			b, _ = json.Marshal(reply.Data)
			var catalog struct {
				Version int
				Tools   []rpc.Tool
			}
			if !reply.OK || json.Unmarshal(b, &catalog) != nil || catalog.Version != 1 || catalog.Tools == nil {
				t.Fatalf("tool catalog: %s %+v", b, reply.Error)
			}
			if enabled {
				if len(catalog.Tools) != 1 || catalog.Tools[0].ID != "execute" || catalog.Tools[0].Name != "Execute" {
					t.Fatalf("enabled tool catalog: %s", b)
				}
			} else if len(catalog.Tools) != 0 {
				t.Fatalf("disabled tool catalog: %s", b)
			}
			reply = call(token, workspaces)
			if enabled {
				raw, _ := json.Marshal(reply.Data)
				var page terminal.WorkspacePage
				want := terminal.Workspace{Name: "project", PWD: project}
				if !reply.OK || json.Unmarshal(raw, &page) != nil || page.PWD != browseDir ||
					!slices.Equal(page.Workspaces, []terminal.Workspace{want}) {
					t.Fatalf("workspace listing: %+v", reply)
				}
				data, _ := json.Marshal(map[string]string{"pwd": project})
				reply = call(token, rpc.Request{ID: "create", Op: "terminal.create", Data: data})
				raw, _ = json.Marshal(reply.Data)
				var created terminal.Descriptor
				if !reply.OK || json.Unmarshal(raw, &created) != nil || created.ID == "" ||
					created.PWD != project || created.Workspace == nil || *created.Workspace != want {
					t.Fatalf("workspace terminal: %+v", reply)
				}
			} else if reply.Error == nil || reply.Error.Code != "forbidden" {
				t.Fatalf("disabled workspace listing: %+v", reply)
			}

			const uploadID = "00000000-0000-4000-8000-000000000012"
			chunk := bytes.Repeat([]byte("x"), 256<<10)
			upload := func(id string, offset int, data []byte) rpc.Request {
				b, _ := json.Marshal(map[string]any{
					"upload_id": uploadID, "name": "note.txt", "mime_type": "text/plain",
					"size_bytes": len(chunk) + 1, "offset": offset, "data_base64": base64.StdEncoding.EncodeToString(data),
				})
				return rpc.Request{ID: id, Op: "attachment.upload_chunk", Data: b}
			}
			first := upload("first", 0, chunk)
			if reply = call("", first); reply.Error == nil || reply.Error.Code != "unauthorized" {
				t.Fatalf("anonymous attachment upload: %+v", reply)
			}
			for _, tt := range []struct {
				req      rpc.Request
				received int
			}{
				{first, len(chunk)},
				{upload("finish", len(chunk), []byte("!")), len(chunk) + 1},
				{first, len(chunk) + 1},
			} {
				reply = call(token, tt.req)
				if !reply.OK || !reflect.DeepEqual(reply.Data, map[string]any{"upload_id": uploadID, "received_bytes": float64(tt.received)}) {
					t.Fatalf("%s: %+v %+v", tt.req.ID, reply, reply.Error)
				}
			}
			for _, attempt := range []struct {
				token string
				req   rpc.Request
			}{
				{token, upload("changed", len(chunk), []byte("?"))},
				{pair(), upload("other", len(chunk), []byte("!"))},
			} {
				reply = call(attempt.token, attempt.req)
				if reply.Error == nil || reply.Error.Code != "attachment_offset_conflict" {
					t.Fatalf("%s: %+v %+v", attempt.req.ID, reply, reply.Error)
				}
			}
		})
	}
}
