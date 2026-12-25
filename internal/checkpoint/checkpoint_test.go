package checkpoint

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyAppendOnlyEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.ndjson")
	initial := []byte("{\"type\":\"reserved\"}\n{\"type\":\"confirmed\"}\n")
	if err := os.WriteFile(path, initial, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Capture(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		log  string
		want error
	}{
		{"unchanged", string(initial), nil},
		{"appended", string(initial) + "{\"type\":\"denied\"}\n", nil},
		{"truncated", string(initial[:len(initial)-1]), ErrTruncated},
		{"rewritten", strings.Replace(string(initial), "reserved", "modified", 1), ErrRewritten},
		{"rewritten with append", strings.Replace(string(initial), "reserved", "modified", 1) + "{}\n", ErrRewritten},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.log), 0600); err != nil {
				t.Fatal(err)
			}
			r, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if got := a.VerifyPrefix(r); !errors.Is(got, tc.want) {
				t.Fatalf("verify = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestInvalidOrIncompleteAnchor(t *testing.T) {
	for _, a := range []Anchor{{Bytes: -1, SHA256: strings.Repeat("0", 64)}, {Bytes: 0, SHA256: "bad"}} {
		if err := a.VerifyPrefix(strings.NewReader("")); err == nil {
			t.Fatal("invalid anchor accepted")
		}
	}
}
