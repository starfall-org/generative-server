package chatstore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
)

func AttachmentID(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func (s *Store) attachmentDir(owner, id string) string {
	hash := sha256.Sum256([]byte(owner + "\x00" + id))
	return filepath.Join(s.dir, ".attachments-"+hex.EncodeToString(hash[:]))
}

func checkAttachmentDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return ErrInvalid
	}
	return nil
}

// ReadAttachment resolves a reference within a single owner and conversation.
func (s *Store) ReadAttachment(owner, id, ref string, size int) ([]byte, error) {
	if !validID(owner) || !validID(id) || len(ref) != sha256.Size*2 || size < 0 || size > MaxConversationBytes {
		return nil, ErrInvalid
	}
	if _, err := hex.DecodeString(ref); err != nil {
		return nil, ErrInvalid
	}
	if err := s.checkDirs(false); err != nil {
		return nil, err
	}
	dir := s.attachmentDir(owner, id)
	if err := checkAttachmentDir(dir); err != nil {
		return nil, err
	}
	data, err := readBoundedRegular(filepath.Join(dir, ref), true)
	if err != nil {
		return nil, err
	}
	if len(data) != size || AttachmentID(data) != ref {
		return nil, ErrInvalid
	}
	return data, nil
}

// writeAttachments runs under the store lock before the snapshot rename. The
// returned rollback removes only blobs created for this snapshot attempt.
func (s *Store) writeAttachments(owner, id string, blobs map[string][]byte) (func(), error) {
	if len(blobs) == 0 {
		return func() {}, nil
	}
	dir := s.attachmentDir(owner, id)
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := checkAttachmentDir(dir); err != nil {
		return nil, err
	}
	var created []string
	rollback := func() {
		for _, path := range created {
			_ = os.Remove(path)
		}
	}
	for ref, data := range blobs {
		if err := writeAttachment(dir, ref, data, &created); err != nil {
			rollback()
			return nil, err
		}
	}
	if err := syncDirs(dir, s.dir); err != nil {
		rollback()
		return nil, err
	}
	return rollback, nil
}

func writeAttachment(dir, ref string, data []byte, created *[]string) error {
	if len(data) > MaxConversationBytes || AttachmentID(data) != ref {
		return ErrInvalid
	}
	path := filepath.Join(dir, ref)
	if old, err := readBoundedRegular(path, true); err == nil {
		if AttachmentID(old) != ref {
			return ErrInvalid
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	*created = append(*created, path)
	return nil
}
