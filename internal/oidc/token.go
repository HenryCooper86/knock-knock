package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

type header struct {
	Alg  string          `json:"alg"`
	Kid  string          `json:"kid"`
	Crit json.RawMessage `json:"crit"`
}

type claims struct {
	Issuer   string   `json:"iss"`
	Audience audience `json:"aud"`
	Party    string   `json:"azp"`
	Nonce    string   `json:"nonce"`
	Issued   int64    `json:"iat"`
	Email    string   `json:"email"`
	Verified truth    `json:"email_verified"`
	Groups   names    `json:"groups"`
}

// names is a list of names, or nothing if the provider sent something else:
// a claim that only makes an offer must not spoil the rest of the statement.
type names []string

func (n *names) UnmarshalJSON(b []byte) error {
	var list []string
	if json.Unmarshal(b, &list) == nil {
		*n = list
	}
	return nil
}

// audience is a string or a list of them.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(a))
}

func (a audience) only(id string) bool { return len(a) == 1 && a[0] == id }

// truth accepts true and "true", which some providers send.
type truth bool

func (t *truth) UnmarshalJSON(b []byte) error {
	*t = string(b) == "true" || string(b) == `"true"`
	return nil
}

func split(token string) (h header, c claims, signed, sig []byte, err error) {
	bad := errors.New("malformed sign-in")
	p := strings.Split(token, ".")
	if len(token) > MaxToken || len(p) != 3 {
		return h, c, nil, nil, bad
	}
	dec := base64.RawURLEncoding.Strict()
	for i, out := range []any{&h, &c} {
		b, err := dec.DecodeString(p[i])
		if err != nil || json.Unmarshal(b, out) != nil {
			return h, c, nil, nil, bad
		}
	}
	if sig, err = dec.DecodeString(p[2]); err != nil || h.Crit != nil {
		return h, c, nil, nil, bad
	}
	return h, c, []byte(p[0] + "." + p[1]), sig, nil
}

type key struct {
	id  string
	pub crypto.PublicKey
}

// verify decides the algorithm by the key, not by what the token claims.
func (k key) verify(alg string, signed, sig []byte) bool {
	sum := sha256.Sum256(signed)
	switch pub := k.pub.(type) {
	case *rsa.PublicKey:
		return alg == "RS256" && rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil
	case *ecdsa.PublicKey:
		return alg == "ES256" && len(sig) == 64 && ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return false
}

func parseKeys(raw []json.RawMessage) (out []key) {
	for _, r := range raw {
		var j struct{ Kty, Kid, Use, Crv, N, E, X, Y string }
		if json.Unmarshal(r, &j) != nil || j.Use != "" && j.Use != "sig" {
			continue // providers may publish keys for other purposes
		}
		num := func(s string) *big.Int {
			b, _ := base64.RawURLEncoding.DecodeString(s)
			return new(big.Int).SetBytes(b)
		}
		switch {
		case j.Kty == "RSA":
			n, e := num(j.N), num(j.E)
			if n.BitLen() >= 2048 && n.BitLen() <= 8192 && e.IsInt64() && e.Int64() >= 3 && e.Int64() < 1<<31 && e.Bit(0) == 1 {
				out = append(out, key{j.Kid, &rsa.PublicKey{N: n, E: int(e.Int64())}})
			}
		case j.Kty == "EC" && j.Crv == "P-256":
			b, _ := base64.RawURLEncoding.DecodeString(j.X)
			y, _ := base64.RawURLEncoding.DecodeString(j.Y)
			if len(b) != 32 || len(y) != 32 {
				continue
			}
			// This also checks that the point is on the curve.
			if pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, b...), y...)); err == nil {
				out = append(out, key{j.Kid, pub})
			}
		}
	}
	return
}

func (v *Verifier) checkSignature(ctx context.Context, h header, signed, sig []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	valid := func() bool {
		for _, k := range v.keys {
			if (h.Kid == "" || k.id == h.Kid) && k.verify(h.Alg, signed, sig) {
				return true
			}
		}
		return false
	}
	if valid() {
		return nil
	}
	// The provider may have a new key. Bad tokens must not cause a request each.
	if time.Since(v.tried) > time.Minute {
		v.tried = time.Now()
		v.problem = v.fetchKeys(ctx)
		if valid() {
			return nil
		}
	}
	if v.problem != nil {
		return fmt.Errorf("cannot check the sign-in: %w", v.problem)
	}
	return errors.New("the provider did not sign this sign-in")
}

func (v *Verifier) fetchKeys(ctx context.Context) error {
	m, err := discover(ctx, v.c.Issuer)
	if err != nil {
		return err
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := get(ctx, m.Keys, &set); err != nil {
		return err
	}
	if v.keys = parseKeys(set.Keys); len(v.keys) == 0 {
		return errors.New("the provider has no usable keys")
	}
	return nil
}
