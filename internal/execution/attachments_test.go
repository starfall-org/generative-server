package execution

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestAttachmentAdapterPayloads(t *testing.T) {
	const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aRr8AAAAASUVORK5CYII="
	image, err := base64.StdEncoding.DecodeString(png)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		kind     string
		group    string
		parts    string
		expected string
	}{
		{"openai", "messages", "content", `[{"type":"text","text":"Attachment: note.txt\nnotes"},{"type":"image_url","image_url":{"url":"data:image/png;base64,` + png + `"}}]`},
		{"openai_responses", "input", "content", `[{"type":"input_text","text":"Attachment: note.txt\nnotes"},{"type":"input_image","detail":"auto","image_url":"data:image/png;base64,` + png + `"}]`},
		{"anthropic", "messages", "content", `[{"type":"text","text":"Attachment: note.txt\nnotes"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + png + `"}}]`},
		{"google", "contents", "parts", `[{"text":"Attachment: note.txt\nnotes"},{"inlineData":{"mimeType":"image/png","data":"` + png + `"}}]`},
	} {
		t.Run(tt.kind, func(t *testing.T) {
			request := make(chan []map[string]json.RawMessage, 1)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var envelope map[string]json.RawMessage
				if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
					t.Error(err)
				}
				var messages []map[string]json.RawMessage
				if err := json.Unmarshal(envelope[tt.group], &messages); err != nil {
					t.Errorf("decode %s: %v", tt.group, err)
				}
				request <- messages
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"error":{"message":"test fixture"}}`)
			}))
			defer upstream.Close()
			s := mobileStateForTest(t, fmt.Sprintf(`{"type":%q,"modelId":"test","baseUrl":%q,"modelConfig":{"supportsVision":true},"auth":{"method":"none"}}`, tt.kind, upstream.URL))
			s.Conversation = []Message{{Role: "user", Attachments: []Attachment{
				{Name: "note.txt", MIMEType: "text/plain", Data: []byte("notes"), Size: 5},
				{Name: "sample.png", MIMEType: "image/png", Data: image, Size: len(image)},
			}}}
			if err := s.ValidateAttachments(); err != nil {
				t.Fatal(err)
			}
			s.HTTPClient, err = ProviderHTTPClient(s, true, false)
			if err != nil {
				t.Fatal(err)
			}
			_ = StreamOutput(context.Background(), s, func(OutputEvent) {})
			select {
			case messages := <-request:
				if len(messages) != 1 {
					t.Fatalf("expected one user message, got %d", len(messages))
				}
				var actual, expected any
				if err := json.Unmarshal(messages[0][tt.parts], &actual); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal([]byte(tt.expected), &expected); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(actual, expected) {
					t.Fatalf("payload: %s", messages[0][tt.parts])
				}
			default:
				t.Fatal("adapter did not call provider")
			}
		})
	}
}
