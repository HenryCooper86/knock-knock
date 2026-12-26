package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"
)

// Status is what `knock status` shows.
type Status struct {
	Network     string       `json:"network"`
	Name        string       `json:"name"`
	IP          netip.Addr   `json:"ip"`
	Connected   bool         `json:"connected"`
	ServerError string       `json:"server_error,omitempty"`
	Entries     int          `json:"entries"`
	Peers       []PeerStatus `json:"peers"`
}

// PeerStatus describes one peer.
type PeerStatus struct {
	Name      string     `json:"name"`
	IP        netip.Addr `json:"ip"`
	Connected bool       `json:"connected"`
	// Path is "direct", "relay" or empty when there is no way to reach the peer.
	Path      string    `json:"path"`
	Endpoint  string    `json:"endpoint,omitempty"`
	RTTMillis float64   `json:"rtt_ms,omitempty"`
	Handshake time.Time `json:"handshake,omitzero"`
	Rx        int64     `json:"rx"`
	Tx        int64     `json:"tx"`
	// Ahead means the peer has log entries this device has not been given. If
	// it persists, the server may be hiding something, such as a revocation.
	Ahead bool `json:"ahead"`
	// Forked means the peer's signed history contradicts this device's. The
	// server may be showing devices different histories.
	Forked bool `json:"forked"`
}

// Status reports the current state.
func (a *Agent) Status() (Status, error) {
	_, stats, err := a.engine.stats()
	if err != nil {
		return Status{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := Status{Network: a.log.Name(), Name: a.self.Name, IP: a.self.IP, Connected: a.connected, ServerError: a.lastErr, Entries: a.log.Len(), Peers: []PeerStatus{}}
	for id, p := range a.peers {
		st := stats[p.device.WireGuard]
		ps := PeerStatus{
			Name: p.device.Name, IP: p.device.IP, Handshake: st.Handshake, Rx: st.Rx, Tx: st.Tx,
			Connected: time.Since(st.Handshake) < sessionLife,
			Ahead:     p.announced.Entries > uint64(a.log.Len()),
			Forked:    p.signed.Payload != nil && a.log.Conflicts(p.announced.Entries, p.announced.Head),
		}
		if r := a.bind.Status(id); r.Direct.IsValid() {
			ps.Path, ps.Endpoint, ps.RTTMillis = "direct", r.Direct.String(), float64(r.RTT.Microseconds())/1000
		} else if r.Relay {
			ps.Path = "relay"
		}
		s.Peers = append(s.Peers, ps)
	}
	slices.SortFunc(s.Peers, func(x, y PeerStatus) int { return x.IP.Compare(y.IP) })
	return s, nil
}

// ListenStatus opens the status socket. Anyone may connect, because access is
// decided by the caller's UID, which the kernel reports.
func ListenStatus(path string) (*net.UnixListener, error) {
	if c, err := net.Dial("unix", path); err == nil {
		c.Close()
		return nil, errors.New("knock is already running")
	}
	if err := os.Remove(path); err != nil && !missing(err) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	return ln, os.Chmod(path, 0o666)
}

// ServeStatus answers each allowed connection with the status and never reads
// from it.
func (a *Agent) ServeStatus(ctx context.Context, ln *net.UnixListener) {
	defer context.AfterFunc(ctx, func() { ln.Close() })()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Warn("status socket", "err", err)
			if !sleep(ctx, time.Second) {
				return
			}
			continue
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			uid, err := peerUID(c)
			if err != nil || !mayRead(uid, a.id.Operator) {
				slog.Warn("refused status request", "uid", uid, "err", err)
				io.WriteString(c, `{"error":"only root and the user who enrolled this device can see its status"}`)
				return
			}
			if s, err := a.Status(); err == nil {
				json.NewEncoder(c).Encode(s)
			}
		}()
	}
}

func mayRead(uid, operator int) bool { return uid == 0 || (operator > 0 && uid == operator) }

// ReadStatus asks a running agent for its status.
func ReadStatus(path string) (Status, error) {
	c, err := net.Dial("unix", path)
	if err != nil {
		return Status{}, fmt.Errorf("knock is not running (start it with 'sudo knock up'): %w", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var r struct {
		Status
		Error string `json:"error"`
	}
	if err := json.NewDecoder(c).Decode(&r); err != nil {
		return Status{}, err
	}
	if r.Error != "" {
		return Status{}, errors.New(r.Error)
	}
	return r.Status, nil
}
