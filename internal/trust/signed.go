// Package trust implements the signed, hash-chained log that defines a network.
// Nothing here trusts the control server.
package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Domain prefixes stop a signature made for one purpose being used for another.
const (
	domainEntry       = "knock-knock/entry/v1\x00"
	domainJoin        = "knock-knock/join/v1\x00"
	domainAnnounce    = "knock-knock/announce/v1\x00"
	domainHash        = "knock-knock/hash/v1\x00"
	domainQuestion    = "knock-knock/introduction/v1\x00"
	domainSignIn      = "knock-knock/sign-in/v1\x00"
	domainFingerprint = "knock-knock/fingerprint/v1\x00"
)

var b64 = base64.RawURLEncoding.Strict()

// Key is a 32-byte public key, either Ed25519 or X25519.
type Key [32]byte

func (k Key) String() string               { return b64.EncodeToString(k[:]) }
func (k Key) IsZero() bool                 { return k == Key{} }
func (k Key) MarshalText() ([]byte, error) { return []byte(k.String()), nil }
func (k *Key) UnmarshalText(b []byte) error {
	return decode32((*[32]byte)(k), b)
}

// Hash is a SHA-256 digest.
type Hash [32]byte

func (h Hash) String() string               { return b64.EncodeToString(h[:]) }
func (h Hash) IsZero() bool                 { return h == Hash{} }
func (h Hash) MarshalText() ([]byte, error) { return []byte(h.String()), nil }
func (h *Hash) UnmarshalText(b []byte) error {
	return decode32((*[32]byte)(h), b)
}

func decode32(dst *[32]byte, b []byte) error {
	raw, err := b64.DecodeString(string(b))
	if err != nil {
		return err
	}
	if len(raw) != 32 {
		return fmt.Errorf("want 32 bytes, got %d", len(raw))
	}
	copy(dst[:], raw)
	return nil
}

// ParseKey decodes the text form of a Key.
func ParseKey(s string) (k Key, err error) { err = k.UnmarshalText([]byte(s)); return }

// ParseHash decodes the text form of a Hash.
func ParseHash(s string) (h Hash, err error) { err = h.UnmarshalText([]byte(s)); return }

// NewSigningKey generates an Ed25519 key.
func NewSigningKey() ed25519.PrivateKey {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return priv
}

// PublicKey returns the public half of priv.
func PublicKey(priv ed25519.PrivateKey) (k Key) {
	copy(k[:], priv.Public().(ed25519.PublicKey))
	return
}

// Signed carries the exact bytes that were signed, so verifiers never re-encode.
type Signed struct {
	Payload []byte `json:"payload"`
	Sig     []byte `json:"sig"`
}

func sign(domain string, priv ed25519.PrivateKey, v any) (Signed, error) {
	p, err := json.Marshal(v)
	if err != nil {
		return Signed{}, err
	}
	return Signed{Payload: p, Sig: ed25519.Sign(priv, append([]byte(domain), p...))}, nil
}

func (s Signed) verify(domain string, by Key) error {
	if !ed25519.Verify(by[:], append([]byte(domain), s.Payload...), s.Sig) {
		return errors.New("bad signature")
	}
	return nil
}

// decodeStrict rejects unknown fields and trailing data, so an old client stops
// instead of ignoring something it does not understand.
func decodeStrict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func hashPayload(p []byte) Hash {
	return sha256.Sum256(append([]byte(domainHash), p...))
}

func fingerprint(p []byte) string {
	sum := sha256.Sum256(append([]byte(domainFingerprint), p...))
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:10])
	return s[:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:]
}

// NormalizeFingerprint accepts what a person might type.
func NormalizeFingerprint(s string) string {
	s = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s))
	if len(s) != 16 {
		return ""
	}
	return s[:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:]
}
