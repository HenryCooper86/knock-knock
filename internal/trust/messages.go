package trust

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"time"
)

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidName reports whether s can be used as a device or network name.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// JoinRequest is signed by the device itself, proving it holds the identity key.
type JoinRequest struct {
	Network   Hash   `json:"network"`
	Identity  Key    `json:"identity"`
	WireGuard Key    `json:"wireguard"`
	Name      string `json:"name"`
}

// SignJoin signs r with the device's identity key.
func SignJoin(priv ed25519.PrivateKey, r JoinRequest) (Signed, error) {
	r.Identity = PublicKey(priv)
	return sign(domainJoin, priv, r)
}

// OpenJoin verifies a join request for the given network.
func OpenJoin(s Signed, network Hash) (r JoinRequest, err error) {
	if err = decodeStrict(s.Payload, &r); err != nil {
		return r, fmt.Errorf("join request: %w", err)
	}
	if err = s.verify(domainJoin, r.Identity); err != nil {
		return r, fmt.Errorf("join request: %w", err)
	}
	switch {
	case len(s.Payload) > maxSmall:
		err = errors.New("join request is too large")
	case r.Network != network:
		err = errors.New("join request is for a different network")
	case !ValidName(r.Name):
		err = errors.New("invalid device name")
	case r.WireGuard.IsZero() || r.WireGuard[31]&0x80 != 0:
		err = errors.New("invalid WireGuard key")
	}
	return r, err
}

// JoinFingerprint is the code an admin compares before approving a device.
func JoinFingerprint(s Signed) string { return fingerprint(s.Payload) }

// maxSmall bounds every signed message except policies.
const maxSmall = 8 << 10

// MaxEndpoints bounds how many addresses a device may announce.
const MaxEndpoints = 16

// Announcement says where a device can be reached and how much of the log it
// has. The log position lets peers notice a server that withholds entries or
// shows devices different histories.
type Announcement struct {
	Network   Hash             `json:"network"`
	Identity  Key              `json:"identity"`
	Time      int64            `json:"time"` // Unix milliseconds
	ProbeKey  Key              `json:"probe_key"`
	Endpoints []netip.AddrPort `json:"endpoints"`
	Entries   uint64           `json:"entries"`
	Head      Hash             `json:"head"` // hash of the last of those entries
	// Report is what the device says it runs. Requirements go by it.
	Report Report `json:"report,omitzero"`
}

// SignAnnouncement signs a with the device's identity key.
func SignAnnouncement(priv ed25519.PrivateKey, a Announcement) (Signed, error) {
	a.Identity = PublicKey(priv)
	return sign(domainAnnounce, priv, a)
}

// OpenAnnouncement verifies an announcement for the given network. The caller
// must still check that the identity belongs to a current device.
func OpenAnnouncement(s Signed, network Hash) (a Announcement, err error) {
	if err = decodeStrict(s.Payload, &a); err != nil {
		return a, fmt.Errorf("announcement: %w", err)
	}
	if err = s.verify(domainAnnounce, a.Identity); err != nil {
		return a, fmt.Errorf("announcement: %w", err)
	}
	switch {
	case len(s.Payload) > maxSmall:
		err = errors.New("announcement is too large")
	case a.Network != network:
		err = errors.New("announcement is for a different network")
	case len(a.Endpoints) > MaxEndpoints:
		err = errors.New("announcement has too many endpoints")
	case a.Report.check() != nil:
		err = fmt.Errorf("announcement has an invalid report: %w", a.Report.check())
	case a.Time > time.Now().Add(MaxClockSkew).UnixMilli():
		// A far-future time would otherwise block every later announcement.
		err = errors.New("announcement is dated in the future")
	}
	return a, err
}

// MaxClockSkew is how far a signer's clock may differ from the verifier's.
const MaxClockSkew = 5 * time.Minute
