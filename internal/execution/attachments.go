package execution

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"mime"
	"strings"
	"unicode/utf8"
)

var (
	ErrAttachmentFormat = errors.New("unsupported attachment format")
	ErrAttachmentModel  = errors.New("model does not support image input")
)

type Attachment struct {
	ID, Name, MIMEType string
	Size               int
	Data               []byte
}

// ValidateAttachments checks the resolved input before acknowledging a run.
func (r State) ValidateAttachments() error {
	for _, message := range r.Conversation {
		for _, a := range message.Attachments {
			mediaType, params, err := mime.ParseMediaType(a.MIMEType)
			if err != nil {
				return ErrAttachmentFormat
			}
			switch mediaType {
			case "text/plain", "text/markdown", "text/csv":
				charset := strings.ToLower(params["charset"])
				if (charset != "" && charset != "utf-8") || !utf8.Valid(a.Data) || bytes.IndexByte(a.Data, 0) >= 0 {
					return ErrAttachmentFormat
				}
			case "image/png", "image/jpeg":
				_, format, err := image.DecodeConfig(bytes.NewReader(a.Data))
				if err != nil || "image/"+format != mediaType {
					return ErrAttachmentFormat
				}
				if !r.Provider.SupportsVision {
					return ErrAttachmentModel
				}
			default:
				return ErrAttachmentFormat
			}
		}
	}
	return nil
}

func (a Attachment) imageType() string {
	mediaType, _, _ := mime.ParseMediaType(a.MIMEType)
	if strings.HasPrefix(mediaType, "image/") {
		return mediaType
	}
	return ""
}

func (a Attachment) dataURL(mediaType string) string {
	return "data:" + mediaType + ";base64," + base64.StdEncoding.EncodeToString(a.Data)
}

func (a Attachment) text() string {
	return "Attachment: " + a.Name + "\n" + string(a.Data)
}
