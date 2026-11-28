package chatsession

import (
	"bytes"
	"encoding/base64"
	"errors"
	"mime"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/starfall-org/generative-server/internal/chatstore"
	"github.com/starfall-org/generative-server/internal/execution"
)

const (
	maxAttachmentFiles   = 20
	maxAttachmentBytes   = 8 << 20
	maxAttachmentTotal   = 16 << 20
	maxAttachmentHistory = 32 << 20
	maxAttachmentChunk   = 256 << 10
	maxPendingBytes      = 128 << 20
	maxPendingFiles      = 256
	attachmentTTL        = 10 * time.Minute
)

var (
	ErrAttachmentMissing    = errors.New("attachment not found")
	ErrAttachmentIncomplete = errors.New("attachment upload is incomplete")
	ErrAttachmentOffset     = errors.New("attachment offset or chunk conflicts with upload")
	ErrAttachmentMetadata   = errors.New("attachment metadata conflicts with upload")
	ErrAttachmentLimit      = errors.New("attachment limit exceeded")
	uploadUUID              = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

func AttachmentCapabilities() map[string]int {
	return map[string]int{"version": 1, "max_files": maxAttachmentFiles, "max_file_bytes": maxAttachmentBytes, "max_total_bytes": maxAttachmentTotal}
}

type AttachmentChunk struct {
	UploadID string  `json:"upload_id"`
	Name     string  `json:"name"`
	MIMEType string  `json:"mime_type"`
	Size     *int    `json:"size_bytes"`
	Offset   *int    `json:"offset"`
	Data     *string `json:"data_base64"`
}

type attachmentRef struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	MIMEType string `json:"mime_type"`
	Size     int    `json:"size_bytes"`
}

type uploadKey struct {
	owner string
	id    string
}

type pendingAttachment struct {
	ref     attachmentRef
	data    []byte
	expires time.Time
	timer   *time.Timer
}

type attachmentUploads struct {
	mu       sync.Mutex
	pending  map[uploadKey]*pendingAttachment
	reserved int
}

func (m *Manager) UploadAttachment(owner string, in AttachmentChunk) (int, error) {
	if owner == "" || m.store == nil || !uploadUUID.MatchString(in.UploadID) || !validAttachmentName(in.Name) ||
		in.Size == nil || *in.Size < 0 || in.Offset == nil || *in.Offset < 0 || in.Data == nil || len(in.MIMEType) > 256 {
		return 0, ErrInvalid
	}
	mediaType, params, err := mime.ParseMediaType(in.MIMEType)
	if err != nil || !strings.Contains(mediaType, "/") {
		return 0, ErrInvalid
	}
	size, offset := *in.Size, *in.Offset
	if size > maxAttachmentBytes || len(*in.Data) > base64.StdEncoding.EncodedLen(maxAttachmentChunk) {
		return 0, ErrAttachmentLimit
	}
	if strings.ContainsAny(*in.Data, "\r\n") {
		return 0, ErrInvalid
	}
	chunk, err := base64.StdEncoding.Strict().DecodeString(*in.Data)
	if err != nil || (len(chunk) == 0 && size != 0) {
		return 0, ErrInvalid
	}
	if len(chunk) > maxAttachmentChunk {
		return 0, ErrAttachmentLimit
	}
	if offset > size || len(chunk) > size-offset {
		return 0, ErrAttachmentOffset
	}

	ref := attachmentRef{Name: in.Name, MIMEType: mime.FormatMediaType(mediaType, params), Size: size}
	key := uploadKey{owner, strings.ToLower(in.UploadID)}
	u := &m.attachments
	u.mu.Lock()
	defer u.mu.Unlock()
	now := time.Now()
	p := u.get(key, now)
	if p == nil {
		if offset != 0 {
			return 0, ErrAttachmentOffset
		}
		var bytes, files int
		for k, other := range u.pending {
			if k.owner == owner {
				bytes += other.ref.Size
				files++
			}
		}
		if len(u.pending) >= maxPendingFiles || size > maxPendingBytes-u.reserved ||
			files >= 2*maxAttachmentFiles || size > 2*maxAttachmentTotal-bytes {
			return 0, ErrAttachmentLimit
		}
		p = &pendingAttachment{ref: ref, data: make([]byte, 0, size), expires: now.Add(attachmentTTL)}
		if u.pending == nil {
			u.pending = make(map[uploadKey]*pendingAttachment)
		}
		u.pending[key] = p
		u.reserved += size
		p.timer = time.AfterFunc(attachmentTTL, func() {
			u.mu.Lock()
			defer u.mu.Unlock()
			if u.pending[key] != p {
				return
			}
			if remaining := time.Until(p.expires); remaining > 0 {
				p.timer.Reset(remaining)
			} else {
				u.remove(key, p)
			}
		})
	} else if p.ref != ref {
		return 0, ErrAttachmentMetadata
	}
	received := len(p.data)
	switch {
	case offset == received:
		p.data = append(p.data, chunk...)
		if len(chunk) > 0 {
			p.expires = now.Add(attachmentTTL)
		}
	case offset > received || len(chunk) > received-offset || !bytes.Equal(p.data[offset:offset+len(chunk)], chunk):
		return 0, ErrAttachmentOffset
	}
	return len(p.data), nil
}

func validAttachmentName(name string) bool {
	return len(name) <= 512 && strings.TrimSpace(name) != "" && utf8.ValidString(name) && strings.IndexFunc(name, unicode.IsControl) == -1
}

// The caller holds u.mu.
func (u *attachmentUploads) get(key uploadKey, now time.Time) *pendingAttachment {
	p := u.pending[key]
	if p != nil && !now.Before(p.expires) {
		u.remove(key, p)
		return nil
	}
	return p
}

func (u *attachmentUploads) remove(key uploadKey, p *pendingAttachment) {
	p.timer.Stop()
	delete(u.pending, key)
	u.reserved -= p.ref.Size
}

func (u *attachmentUploads) revoke(owner string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for key, p := range u.pending {
		if owner == "" || key.owner == owner {
			u.remove(key, p)
		}
	}
}

func (u *attachmentUploads) resolve(owner string, ids []string) ([]attachmentRef, map[string][]byte, error) {
	if len(ids) == 0 {
		return nil, nil, nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	refs := make([]attachmentRef, 0, len(ids))
	blobs := make(map[string][]byte, len(ids))
	seen := make(map[string]bool, len(ids))
	total := 0
	now := time.Now()
	for _, id := range ids {
		if seen[id] {
			return nil, nil, ErrInvalid
		}
		seen[id] = true
		p := u.get(uploadKey{owner, id}, now)
		if p == nil {
			return nil, nil, ErrAttachmentMissing
		}
		if len(p.data) != p.ref.Size {
			return nil, nil, ErrAttachmentIncomplete
		}
		total += p.ref.Size
		if total > maxAttachmentTotal {
			return nil, nil, ErrAttachmentLimit
		}
		ref := p.ref
		ref.ID = chatstore.AttachmentID(p.data)
		refs = append(refs, ref)
		blobs[ref.ID] = p.data
	}
	return refs, blobs, nil
}

func (m *Manager) resolveRunAttachments(owner, id string, state *execution.State, blobs map[string][]byte, secrets []string) error {
	read := make(map[string][]byte)
	total := 0
	for i := range state.Conversation {
		message := &state.Conversation[i]
		if len(message.Attachments) > maxAttachmentFiles {
			return ErrAttachmentLimit
		}
		for j := range message.Attachments {
			a := &message.Attachments[j]
			if message.Role != "user" || !validAttachmentName(a.Name) || a.Size < 0 || a.Size > maxAttachmentBytes {
				return ErrInvalid
			}
			total += a.Size
			if total > maxAttachmentHistory {
				return ErrAttachmentLimit
			}
			if hasSecret(a.Name, secrets) || hasSecret(a.MIMEType, secrets) || hasSecret(a.ID, secrets) {
				return ErrSecretLeak
			}
			data, ok := read[a.ID]
			if i == len(state.Conversation)-1 {
				data, ok = blobs[a.ID]
			}
			if !ok {
				var err error
				data, err = m.store.ReadAttachment(owner, id, a.ID, a.Size)
				if errors.Is(err, os.ErrNotExist) {
					return ErrAttachmentMissing
				}
				if err != nil {
					return err
				}
				read[a.ID] = data
			}
			if len(data) != a.Size {
				return ErrInvalid
			}
			for _, secret := range secrets {
				if bytes.Contains(data, []byte(secret)) {
					return ErrSecretLeak
				}
			}
			a.Data = data
		}
	}
	return nil
}

func modelAttachments(refs []attachmentRef) []execution.Attachment {
	if len(refs) == 0 {
		return nil
	}
	out := make([]execution.Attachment, len(refs))
	for i, ref := range refs {
		out[i] = execution.Attachment{ID: ref.ID, Name: ref.Name, MIMEType: ref.MIMEType, Size: ref.Size}
	}
	return out
}
