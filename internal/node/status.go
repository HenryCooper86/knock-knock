package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/HenryCooper86/knock-knock/internal/trust"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/filter"
	"github.com/HenryCooper86/knock-knock/internal/flow"
	"github.com/HenryCooper86/knock-knock/internal/policy"
	"github.com/HenryCooper86/knock-knock/internal/stream"
)

// Status is what `knk status` shows.
type Status struct {
	Network string     `json:"network"`
	ID      trust.Hash `json:"network_id"`
	Name    string     `json:"name"`
	IP      netip.Addr `json:"ip"`
	// Who says who this device is in the signed log: its key, who signed in
	// on it and the groups it is in.
	Who
	Connected   bool   `json:"connected"`
	Server      string `json:"server"` // address of the one in use
	ServerError string `json:"server_error,omitempty"`
	Entries     int    `json:"entries"`
	// Head is the last of those entries.
	Head trust.Hash `json:"head"`
	// Expires is when this device stops being a member unless it is renewed.
	Expires time.Time `json:"expires,omitzero"`
	// Report is what this device tells the others it runs, and Unmet what
	// the rules require of it that it lacks. With any, it can open nothing.
	Report trust.Report `json:"report"`
	Unmet  []string     `json:"unmet,omitempty"`
	Peers  []PeerStatus `json:"peers"`
	// Policy is false until an admin has set one, when nothing is allowed.
	Policy bool          `json:"policy"`
	Routes []RouteStatus `json:"routes"`
	// Exit is where this device's internet traffic goes, if it asked for one.
	Exit *RouteStatus `json:"exit,omitempty"`
	// Relay says how this device stands as a relay and which relays it can
	// send through. It is absent in a network that has none.
	Relay *RelayStatus `json:"relay,omitempty"`
	// DNS lists the signed DNS servers in use here, by domain.
	DNS        []DNSStatus    `json:"dns,omitempty"`
	DNSProblem string         `json:"dns_problem,omitempty"`
	Blocked    []filter.Block `json:"blocked"`
	// Streams says how each log destination of this device is doing, and
	// StreamProblem why none is in use although some were set up.
	Streams       []stream.Status `json:"streams,omitempty"`
	StreamProblem string          `json:"stream_problem,omitempty"`
	// Workflows says what this device's workflows are and how each is doing,
	// Channels where they tell (without addresses or passwords), Prepared
	// the changes they left for an admin to sign, and WorkflowProblem why
	// they are not in use although some were set up.
	Workflows       []flow.Flow   `json:"workflows,omitempty"`
	WorkflowStatus  []flow.Status `json:"workflow_status,omitempty"`
	Channels        []flow.Place  `json:"channels,omitempty"`
	Prepared        []flow.Draft  `json:"prepared,omitempty"`
	WorkflowProblem string        `json:"workflow_problem,omitempty"`
}

// RouteStatus describes a route this device may use or serves.
type RouteStatus struct {
	Name   string       `json:"name"`
	Prefix netip.Prefix `json:"prefix"`
	Via    string       `json:"via"`
	Serve  bool         `json:"serve"`           // this device is the one forwarding
	Allow  string       `json:"allow,omitempty"` // what this device may open there
	// Problem says why the route is not in use, if so.
	Problem string `json:"problem,omitempty"`
	// Routers are the devices that lead to the network, in the order an
	// admin signed, when there are several. Via is the one in use.
	Routers []RouterStatus `json:"routers,omitempty"`
}

// RouterStatus is one of several devices that lead to a network, as this
// device sees it.
type RouterStatus struct {
	Name string `json:"name"`
	// State is "in use", "ready", "this device", or why it is not used:
	// "it does not answer", "it was stopped", "it is on, but not
	// forwarding", "it has expired".
	// It is empty on a device that leads to the network itself, which
	// does not ask the others.
	State string `json:"state,omitempty"`
}

// DNSStatus is a domain and the servers this device asks about it.
type DNSStatus struct {
	Domain  string       `json:"domain"`
	Servers []netip.Addr `json:"servers"`
}

// Who is what the signed log says about a device beyond its name and
// address: what an admin signed, not what the device says of itself.
type Who struct {
	Key    string   `json:"key,omitempty"`
	Owner  string   `json:"owner,omitempty"` // who signed in on it, if anyone
	Groups []string `json:"groups,omitempty"`
	Guest  bool     `json:"guest,omitempty"` // from outside, let in to some things for a time
}

func who(d trust.Device) Who {
	return Who{Key: d.Identity.String(), Owner: d.Owner, Groups: d.Groups, Guest: d.Guest != nil}
}

// PeerStatus describes one peer.
type PeerStatus struct {
	Name string     `json:"name"`
	IP   netip.Addr `json:"ip"`
	Who
	// Expires is when the peer stops being a member unless it is renewed.
	Expires   time.Time `json:"expires,omitzero"`
	Connected bool      `json:"connected"`
	// Knock is the version of knock that the peer says it runs.
	Knock string `json:"knock,omitempty"`
	// In and Out are what the policy lets each side open on the other. If both
	// are "nothing", the devices are not connected at all.
	In  string `json:"in"`
	Out string `json:"out"`
	// Unmet is what the rules require of the peer that it does not say it
	// runs. With any, this device lets it open nothing.
	Unmet  []string `json:"unmet,omitempty"`
	Linked bool     `json:"linked"`
	// Path is "direct", "through" a device that is a relay, "relay" for the
	// servers' relay, or empty when there is no way to reach the peer.
	Path string `json:"path"`
	// Through names the relay that carries, when Path is "through".
	Through   string    `json:"through,omitempty"`
	Endpoint  string    `json:"endpoint,omitempty"`
	RTTMillis float64   `json:"rtt_ms,omitempty"`
	Handshake time.Time `json:"handshake,omitzero"`
	Rx        int64     `json:"rx"`
	Tx        int64     `json:"tx"`
	// Entries is how many log entries the peer said it has, and Head the last.
	Entries uint64     `json:"entries,omitempty"`
	Head    trust.Hash `json:"head,omitzero"`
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
	a.flows.Refresh()
	a.mu.Lock()
	defer a.mu.Unlock()
	s := Status{Network: a.log.Name(), ID: a.log.ID(), Name: a.self.Name, IP: a.self.IP, Connected: a.connected, Server: a.client.Server().Addr, ServerError: a.lastErr, Entries: a.log.Len(), Head: a.log.Head(), Peers: []PeerStatus{}, Routes: []RouteStatus{},
		Policy: a.log.Policy() != nil, Blocked: a.filter.Blocks()}
	self, _ := a.log.Device(a.id.ID())
	s.Expires, s.Who = self.Expires, who(self)
	s.Report, s.Unmet = a.report, policy.Unmet(a.log.Policy(), self, a.report)
	for id, p := range a.peers {
		st := stats[p.device.WireGuard]
		ps := PeerStatus{
			Name: p.device.Name, IP: p.device.IP, Who: who(p.device), Expires: p.device.Expires, Handshake: st.Handshake, Linked: p.linked,
			In: a.open(a.log.Policy(), p.device, policy.Target{Device: self}).String(), Out: a.open(a.log.Policy(), self, policy.Target{Device: p.device}).String(), Unmet: policy.Unmet(a.log.Policy(), p.device, a.said(p.device)), Rx: st.Rx, Tx: st.Tx,
			Connected: time.Since(st.Handshake) < sessionLife,
			Knock:     a.said(p.device).Knock,
			Entries:   p.announced.Entries,
			Head:      p.announced.Head,
			Ahead:     p.announced.Entries > uint64(a.log.Len()),
			Forked:    p.signed.Payload != nil && a.log.Conflicts(p.announced.Entries, p.announced.Head),
		}
		if r := a.bind.Status(id); !p.linked {
			// A path may be kept to it for carrying, which says nothing
			// about reaching it: the rules do not connect the two.
		} else if r.Direct.IsValid() {
			ps.Path, ps.Endpoint, ps.RTTMillis = "direct", r.Direct.String(), float64(r.RTT.Microseconds())/1000
		} else if via, ok := a.peers[r.Through]; ok {
			ps.Path, ps.Through, ps.RTTMillis = "through", via.device.Name, float64(r.RTT.Microseconds())/1000
		} else if r.Relay {
			ps.Path = "relay"
		}
		s.Peers = append(s.Peers, ps)
	}
	s.Relay = a.relayStatus()
	r := a.routeAccess(self, nil)
	for _, x := range slices.Concat(r.serve, r.use) {
		serve := x.Through(self.Identity)
		at := x.Via
		if serve {
			at = self.Identity
		} else if len(x.Also) > 0 {
			at = a.via[x.Name]
		}
		via, _ := a.log.Device(at)
		rs := RouteStatus{Name: x.Name, Prefix: x.Prefix, Via: via.Name, Serve: serve, Problem: a.routeProblems[x.Name]}
		if !rs.Serve {
			rs.Allow = a.open(a.log.Policy(), self, policy.RouteTarget(x, a.log.Routes())).String()
		}
		for _, k := range x.Routers() {
			if len(x.Also) == 0 {
				break
			}
			d, _ := a.log.Device(k)
			st := RouterStatus{Name: d.Name}
			switch {
			case k == self.Identity:
				st.State = "this device"
			case serve:
			case k == at:
				st.State = "in use"
			default:
				st.State = a.whyNot(k)
			}
			rs.Routers = append(rs.Routers, st)
		}
		// The one in use is the best there is, which may be none.
		if lead := a.standingOf(at); !serve && len(x.Also) > 0 && rs.Problem == "" && !lead.up && time.Since(lead.since) > settleFor {
			rs.Problem = "none of the devices that lead here can be reached and forwards; " + via.Name + ": " + a.whyNot(at)
		}
		s.Routes = append(s.Routes, rs)
	}
	if a.opt.Exit != "" {
		s.Exit = &RouteStatus{Name: a.opt.Exit, Prefix: trust.Internet, Problem: a.exitProblem}
		if x := r.exit; x != nil {
			via, _ := a.log.Device(x.Via)
			s.Exit.Via, s.Exit.Allow = via.Name, a.open(a.log.Policy(), self, policy.RouteTarget(*x, a.log.Routes())).String()
		}
	}
	for _, z := range a.dnsZones {
		s.DNS = append(s.DNS, DNSStatus{z.Domain, z.Servers})
	}
	s.DNSProblem = a.dnsProblem
	s.Streams, s.StreamProblem = a.streams.Status(), a.streams.Problem()
	s.Workflows, s.WorkflowStatus, s.Channels, s.Prepared, s.WorkflowProblem = a.flows.Flows(), a.flows.Status(), a.flows.Places(), a.flows.Drafts(), a.flows.Problem()
	slices.SortFunc(s.Peers, func(x, y PeerStatus) int { return x.IP.Compare(y.IP) })
	return s, nil
}

// ListenStatus opens the status socket. Anyone may connect, because access is
// decided by the caller's UID, which the kernel reports. On Windows, which
// does not report it, the folder of the socket decides who may connect.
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
	return ln, openToAll(path)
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

// NotRunning is how ReadStatus begins when nothing answers.
const NotRunning = "knock is not running (start it with " + startWith + ")"

// ReadStatus asks a running agent for its status.
func ReadStatus(path string) (Status, error) {
	c, err := net.Dial("unix", path)
	if denied(err) {
		return Status{}, errors.New("only an administrator and the user who enrolled this device can see its status")
	}
	if err != nil {
		return Status{}, fmt.Errorf("%s: %w", NotRunning, err)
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
