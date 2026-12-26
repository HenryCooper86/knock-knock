// Package transport provides TLS 1.3 where both sides are identified by an
// Ed25519 key. Certificates are only containers for keys; no CA is involved.
package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"time"

	"knock-knock/internal/trust"
)

// RelayProtocol is the TLS application protocol that selects the relay.
const RelayProtocol = "knock-relay/1"

func certificate(priv ed25519.PrivateKey) (tls.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
	}, &x509.Certificate{SerialNumber: big.NewInt(1)}, priv.Public(), priv)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, err
}

// PeerKey returns the key the other side proved it holds in the handshake.
func PeerKey(cs *tls.ConnectionState) (k trust.Key, err error) {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return k, errors.New("peer sent no key")
	}
	pub, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return k, errors.New("peer key is not Ed25519")
	}
	copy(k[:], pub)
	return k, nil
}

// ServerConfig requires every client to present a key.
func ServerConfig(priv ed25519.PrivateKey) (*tls.Config, error) {
	cert, err := certificate(priv)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		// Proves the client holds the key. Handlers decide what it may do.
		ClientAuth: tls.RequireAnyClientCert,
		NextProtos: []string{"http/1.1", RelayProtocol},
	}, err
}

// ClientConfig authenticates as priv and accepts only the server holding key server.
func ClientConfig(priv ed25519.PrivateKey, server trust.Key) (*tls.Config, error) {
	cert, err := certificate(priv)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ServerName:   "knock-knock",
		// CA validation is replaced by the exact key match below. TLS still
		// verifies that the server holds the private key.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			k, err := PeerKey(&cs)
			if err == nil && k != server {
				err = errors.New("server key does not match the one in the link; refusing to connect")
			}
			return err
		},
	}, err
}
