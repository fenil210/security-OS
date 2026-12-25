// Package checkpoint checks an append-only evidence file against a digest
// retained independently of the writer. It does not authenticate its writer,
// validate appended records, or establish that a logged event occurred.
package checkpoint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

var (
	ErrTruncated = errors.New("evidence is shorter than the checkpoint")
	ErrRewritten = errors.New("checkpoint prefix digest differs")
)

// Anchor identifies the exact byte prefix observed by an independent reader.
// Hold it outside the evidence writer's trust boundary.
type Anchor struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// Capture reads a complete, stable snapshot. The caller must stop concurrent
// writes or select a committed record boundary before capturing it.
func Capture(r io.Reader) (Anchor, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return Anchor{}, fmt.Errorf("read evidence: %w", err)
	}
	return Anchor{Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// VerifyPrefix verifies the anchored bytes without rejecting valid appends.
// It returns an error if the anchor is invalid or the reader is incomplete.
// This check alone says nothing about the validity of the unanchored suffix.
func (a Anchor) VerifyPrefix(r io.Reader) error {
	want, err := hex.DecodeString(a.SHA256)
	if a.Bytes < 0 || err != nil || len(want) != sha256.Size {
		return errors.New("invalid evidence checkpoint")
	}
	h := sha256.New()
	if _, err := io.CopyN(h, r, a.Bytes); err != nil {
		if errors.Is(err, io.EOF) {
			return ErrTruncated
		}
		return fmt.Errorf("read evidence prefix: %w", err)
	}
	if !bytes.Equal(h.Sum(nil), want) {
		return ErrRewritten
	}
	return nil
}
