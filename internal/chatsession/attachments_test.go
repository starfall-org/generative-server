package chatsession

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/starfall-org/generative-server/internal/chatstore"
	"github.com/starfall-org/generative-server/internal/execution"
)

func TestAttachmentRunPersistsOrderedReferencesAndRestoresHistory(t *testing.T) {
	const (
		owner       = "paired-owner"
		first       = "00000000-0000-4000-8000-000000000001"
		second      = "00000000-0000-4000-8000-000000000002"
		other       = "00000000-0000-4000-8000-000000000003"
		unsupported = "00000000-0000-4000-8000-000000000004"
		image       = "00000000-0000-4000-8000-000000000005"
	)
	requests := make(chan struct {
		Messages []struct {
			Role    string
			Content json.RawMessage
		}
	}, 8)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string
				Content json.RawMessage
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		requests <- body
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"id\":\"x\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"answer\"}}]}\n\ndata: [DONE]\n\n")
	}))
	defer upstream.Close()
	dir := filepath.Join(t.TempDir(), "data")
	store := chatstore.New(dir)
	m := New(store)
	defer m.Revoke("")
	m.AllowLocalAPI(true)
	appendChunk := func(owner, id, name, media string, size, offset int, data string) {
		t.Helper()
		if got, err := m.UploadAttachment(owner, AttachmentChunk{id, name, media, &size, &offset, &data}); err != nil || got < offset {
			t.Fatalf("upload %s: %d %v", name, got, err)
		}
	}
	upload := func(owner, id, name, media, data string) {
		t.Helper()
		appendChunk(owner, id, name, media, len(data), 0, base64.StdEncoding.EncodeToString([]byte(data)))
	}
	upload(owner, first, "second.txt", "text/plain", "second body")
	appendChunk(owner, second, "../first.txt", "text/plain", len("first body"), 0, "Zg==")
	upload("different-owner", other, "private.txt", "text/plain", "someone else's file")
	upload(owner, unsupported, "file.zip", "application/zip", "other")
	png, err := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aRr8AAAAASUVORK5CYII=")
	if err != nil {
		t.Fatal(err)
	}
	upload(owner, image, "pixel.png", "image/png", string(png))

	runtime, _ := json.Marshal(map[string]any{"source": "mobile_ephemeral", "provider": map[string]any{"type": "openai", "baseUrl": upstream.URL, "modelId": "test", "auth": map[string]string{"method": "none"}}})
	initial, err := m.Open(owner, "c", sample, runtime)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		id  string
		err error
	}{
		{second, ErrAttachmentIncomplete},
		{other, ErrAttachmentMissing},
		{unsupported, execution.ErrAttachmentFormat},
		{image, execution.ErrAttachmentModel},
	} {
		if err := m.Run(owner, "c", "rejected", "", tt.id); !errors.Is(err, tt.err) {
			t.Fatalf("%s: expected %v, got %v", tt.id, tt.err, err)
		}
	}
	if after, err := m.Get(owner, "c"); err != nil || after.Revision != initial.Revision {
		t.Fatalf("rejected run changed the chat: %+v %v", after, err)
	}

	appendChunk(owner, second, "../first.txt", "text/plain", len("first body"), 1, base64.StdEncoding.EncodeToString([]byte("irst body")))
	if err := m.Run(owner, "c", "with-files", "", second, first); err != nil {
		t.Fatal(err)
	}
	if err := m.Run(owner, "c", "with-files", "", second, first); err != nil {
		t.Fatalf("repeated run: %v", err)
	}
	if err := m.Run(owner, "c", "with-files", "", first, second); !errors.Is(err, ErrReplay) {
		t.Fatalf("different attachment order with same request ID: %v", err)
	}
	awaitRun := func(m *Manager) *View {
		t.Helper()
		wake, cancel, err := m.Subscribe(owner, "c")
		if err != nil {
			t.Fatal(err)
		}
		defer cancel()
		deadline := time.After(10 * time.Second)
		var cursor uint64
		for {
			events, err := m.Events(owner, "c", cursor)
			if err != nil {
				t.Fatal(err)
			}
			for _, event := range events {
				cursor = event.Seq
				switch event.Kind {
				case "error":
					t.Fatalf("run failed: %+v", event)
				case "completed":
					view, err := m.Get(owner, "c")
					if err != nil {
						t.Fatal(err)
					}
					return &view
				}
			}
			select {
			case <-wake:
			case <-deadline:
				t.Fatal("run did not complete")
			}
		}
	}
	view := awaitRun(m)
	if raw := string(view.Conversation); !strings.Contains(raw, `"server_attachments"`) || !strings.Contains(raw, `"name":"../first.txt"`) || strings.Contains(raw, "first body") {
		t.Fatalf("stored conversation: %s", raw)
	}
	request := <-requests
	expected := `[{"text":"Attachment: ../first.txt\nfirst body","type":"text"},{"text":"Attachment: second.txt\nsecond body","type":"text"}]`
	if len(request.Messages) == 0 || !chatstore.Equal(request.Messages[len(request.Messages)-1].Content, json.RawMessage(expected)) {
		t.Fatalf("model request did not receive attachments in selection order: %+v", request)
	}

	m.Revoke("")
	reopened := New(chatstore.New(dir))
	defer reopened.Revoke("")
	reopened.AllowLocalAPI(true)
	if _, err := reopened.Open(owner, "c", nil, runtime); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Run(owner, "c", "continued", "follow up"); err != nil {
		t.Fatal(err)
	}
	view = awaitRun(reopened)
	request = <-requests
	found := false
	for _, message := range request.Messages {
		if message.Role == "user" && chatstore.Equal(message.Content, json.RawMessage(expected)) {
			found = true
		}
	}
	if !found {
		t.Fatalf("model did not receive prior attachments: %+v", request)
	}
	if err := reopened.Delete(owner, "c", "delete", &view.Revision); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadAttachment(owner, "c", chatstore.AttachmentID([]byte("first body")), len("first body")); err == nil {
		t.Fatal("deleted chat retained its attachment")
	}
}

func TestAttachmentUploadExpiryReleasesReservation(t *testing.T) {
	m := New(chatstore.New(t.TempDir()))
	defer m.Revoke("")
	const owner = "paired-owner"
	const id = "00000000-0000-4000-8000-000000000001"
	size, offset, data := 2, 0, "YQ=="
	if _, err := m.UploadAttachment(owner, AttachmentChunk{id, "note.txt", "text/plain", &size, &offset, &data}); err != nil {
		t.Fatal(err)
	}
	u := &m.attachments
	u.mu.Lock()
	p := u.pending[uploadKey{owner, id}]
	p.expires = time.Now()
	p.timer.Reset(0)
	u.mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		cleaned := u.reserved == 0 && len(u.pending) == 0
		u.mu.Unlock()
		if cleaned {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("upload timer did not release its reservation")
}
