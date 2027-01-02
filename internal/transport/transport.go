// Package transport provides TLS 1.3 where both sides are identified by an
// Ed25519 key. Certificates are only containers for keys; no CA is involved.
package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// TLS application protocols that share the server's port with HTTP.
const (
	RelayProtocol = "knock-relay/1"
	// RelayForProtocol carries a device's relay connection from the server it
	// reached to the active one. The device's key comes first.
	RelayForProtocol = "knock-relay-for/1"
	// RaftProtocol keeps the servers' copies of the log in agreement.
	RaftProtocol = "knock-raft/1"
)

// ErrOtherKey means that whoever answers at a server's address has another key.
var ErrOtherKey = errors.New("server key does not match the one in the link; refusing to connect")

// Dialer notices within about 15 seconds that the other computer is gone, even
// if it lost power and could not say so.
var Dialer = &net.Dialer{Timeout: 5 * time.Second, KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 6 * time.Second, Interval: 3 * time.Second, Count: 3}}

// HTTP returns a transport for HTTPS with cfg.
func HTTP(cfg *tls.Config) *http.Transport {
	return &http.Transport{
		DialContext:         Dialer.DialContext,
		TLSClientConfig:     cfg,
		TLSHandshakeTimeout: 5 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConnsPerHost: 32,
	}
}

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
		NextProtos: []string{"http/1.1", RelayProtocol, RelayForProtocol, RaftProtocol},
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
				err = ErrOtherKey
			}
			return err
		},
	}, err
}

// Dial opens a connection to s for one of the protocols above.
func Dial(ctx context.Context, priv ed25519.PrivateKey, s trust.Server, protocol string) (*tls.Conn, error) {
	cfg, err := ClientConfig(priv, s.Key)
	if err != nil {
		return nil, err
	}
	cfg.NextProtos = []string{protocol}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := (&tls.Dialer{NetDialer: Dialer, Config: cfg}).DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return nil, err
	}
	if t := c.(*tls.Conn); t.ConnectionState().NegotiatedProtocol == protocol {
		return t, nil
	}
	c.Close()
	return nil, errors.New("server does not offer " + protocol)
}

// KeyAt returns the key of whoever answers at addr. Who that is, is for the
// caller to find out. They learn nothing about this device.
func KeyAt(ctx context.Context, addr string) (k trust.Key, err error) {
	cfg, err := ClientConfig(trust.NewSigningKey(), k)
	if err != nil {
		return k, err
	}
	cfg.VerifyConnection = nil
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := (&tls.Dialer{NetDialer: Dialer, Config: cfg}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return k, err
	}
	defer c.Close()
	cs := c.(*tls.Conn).ConnectionState()
	return PeerKey(&cs)
}
