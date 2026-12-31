package path

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// Probes test whether a path works. They share WireGuard's socket, so the
// first byte must differ from WireGuard (1-4) and STUN (below 0x40).
//
//	magic[4] | sender identity[32] | nonce[24] | sealed(type[1] | txid[12] | receipt[72])
//
// All probes are the same size, so an answer never exceeds its question.
const (
	magic    = "KNK1"
	bodyLen  = 1 + 12 + slots*8
	probeLen = 4 + 32 + chacha20poly1305.NonceSizeX + bodyLen + chacha20poly1305.Overhead
)

const (
	ping byte = 1 // answer with a pong to the address this came from
	pong byte = 2
	// call is sent over the relay: "I am probing you now, probe me too". Its
	// transaction ID is the time, so the relay cannot replay it.
	call byte = 3
	// ask goes to a device that leads to a network: "do you forward right
	// now?". It is answered with ready or idle and the same transaction ID,
	// by the way it came. A knock from before these answers nothing.
	ask   byte = 4
	ready byte = 5
	idle  byte = 6
	// bye is sent by a device that stops forwarding, to everyone, so that
	// nobody has to wait for its silence. Like a call it carries the time.
	bye byte = 7
)

type txID [12]byte

// ProbeKey derives the device's probe key from its identity seed. It is
// separate from the WireGuard key so neither protocol can affect the other.
func ProbeKey(identity ed25519.PrivateKey) *ecdh.PrivateKey {
	raw, err := hkdf.Key(sha256.New, identity.Seed(), nil, "knock-knock/probe-key/v1", 32)
	if err != nil {
		panic(err)
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		panic(err)
	}
	return k
}

// PublicProbeKey returns the key to announce.
func PublicProbeKey(k *ecdh.PrivateKey) trust.Key { return trust.Key(k.PublicKey().Bytes()) }

// sealer encrypts and decrypts probes with one peer. Each direction has its own
// key, so an attacker cannot reflect a device's probes back at it as if they
// came from the peer.
type sealer struct {
	self       trust.Key
	send, recv cipher.AEAD
	// pass and take seal what a relay carries, to and from this peer. They
	// are other keys than the probes', so neither can be taken for the other.
	pass, take cipher.AEAD
}

// newSealer returns a sealer for the peer announcing probe key peer. identity
// labels outgoing probes and is this device's own.
func newSealer(identity trust.Key, priv *ecdh.PrivateKey, peer trust.Key) (*sealer, error) {
	pub, err := ecdh.X25519().NewPublicKey(peer[:])
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(pub) // fails for low-order keys
	if err != nil {
		return nil, err
	}
	own := PublicProbeKey(priv)
	direction := func(use string, from, to trust.Key) (cipher.AEAD, error) {
		k, err := hkdf.Key(sha256.New, shared, nil, "knock-knock/"+use+"/v1"+string(from[:])+string(to[:]), 32)
		if err != nil {
			return nil, err
		}
		return chacha20poly1305.NewX(k)
	}
	s := &sealer{self: identity}
	var e1, e2, e3, e4 error
	s.send, e1 = direction("probe", own, peer)
	s.recv, e2 = direction("probe", peer, own)
	s.pass, e3 = direction("carry", own, peer)
	s.take, e4 = direction("carry", peer, own)
	return s, errors.Join(e1, e2, e3, e4)
}

func (s *sealer) seal(typ byte, id txID, r receipt) []byte {
	b := make([]byte, 0, probeLen)
	b = append(b, magic...)
	b = append(b, s.self[:]...)
	var nonce [chacha20poly1305.NonceSizeX]byte
	rand.Read(nonce[:])
	b = append(b, nonce[:]...)
	body := append(make([]byte, 0, bodyLen), typ)
	body = append(body, id[:]...)
	for _, h := range r {
		body = append(body, h[:]...)
	}
	return s.send.Seal(b, nonce[:], body, nil)
}

func (s *sealer) open(b []byte) (typ byte, id txID, r receipt, ok bool) {
	p, err := s.recv.Open(nil, b[36:36+chacha20poly1305.NonceSizeX], b[36+chacha20poly1305.NonceSizeX:], nil)
	if err != nil {
		return 0, id, r, false
	}
	for i := range r {
		r[i] = digest(p[13+8*i:])
	}
	return p[0], txID(p[1:]), r, true
}

// probeSender returns the claimed sender if b is shaped like a probe.
func probeSender(b []byte) (k trust.Key, ok bool) {
	if len(b) != probeLen || string(b[:4]) != magic {
		return k, false
	}
	return trust.Key(b[4:36]), true
}
