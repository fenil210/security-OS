// Package receipt defines an explicitly scoped, target-signed statement about
// an operation. A valid signature establishes who made the statement, not
// that the target is honest or that an effect happened exactly once.
package receipt

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const domain = "proofgate/receipt/v1\n"

type Outcome string

const (
	Applied    Outcome = "applied"
	NotApplied Outcome = "not_applied"
)

// Statement binds the target's assertion to the request and policy observed
// during dispatch. EvidenceSHA256 identifies a target-owned evidence record.
type Statement struct {
	OperationID        string  `json:"operation_id"`
	ArgsSHA256         string  `json:"args_sha256"`
	PolicySHA256       string  `json:"policy_sha256"`
	Outcome            Outcome `json:"outcome"`
	EvidenceSHA256     string  `json:"evidence_sha256"`
	ObservedAtUnixNano int64   `json:"observed_at_unix_nano"`
}

type Signed struct {
	Statement Statement `json:"statement"`
	Signature string    `json:"signature"`
}

func SHA256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func digestValid(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s
}
func payload(s Statement) ([]byte, error) {
	if !digestValid(s.OperationID) || !digestValid(s.ArgsSHA256) || !digestValid(s.PolicySHA256) || !digestValid(s.EvidenceSHA256) || s.ObservedAtUnixNano <= 0 || (s.Outcome != Applied && s.Outcome != NotApplied) {
		return nil, errors.New("invalid receipt statement")
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return append([]byte(domain), b...), nil
}

// Sign is called in the independent target, after its own durable evidence
// supports the assertion. The private key must never be installed in Proofgate.
func Sign(key ed25519.PrivateKey, s Statement) (Signed, error) {
	p, err := payload(s)
	if err != nil {
		return Signed{}, err
	}
	if len(key) != ed25519.PrivateKeySize {
		return Signed{}, errors.New("invalid receipt private key")
	}
	return Signed{Statement: s, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, p))}, nil
}

func PublicKey(encoded string) (ed25519.PublicKey, error) {
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(key) != encoded {
		return nil, errors.New("invalid receipt public key")
	}
	return ed25519.PublicKey(key), nil
}

func Verify(key ed25519.PublicKey, r Signed) error {
	p, err := payload(r.Statement)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != r.Signature || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, p, sig) {
		return errors.New("invalid receipt signature")
	}
	return nil
}

// Digest identifies the exact signed statement and canonical signature.
func Digest(r Signed) string {
	data, _ := json.Marshal(r)
	return SHA256(data)
}
