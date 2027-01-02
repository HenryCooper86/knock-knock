// Package api defines the control protocol and its client.
package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// PollTime is how long the server holds a sync request open when nothing changes.
const PollTime = 25 * time.Second

type ClaimRequest struct {
	Code  trust.Key    `json:"code"`
	Entry trust.Signed `json:"entry"`
}

type EnlistRequest struct {
	Code    trust.Key    `json:"code"`
	Genesis trust.Signed `json:"genesis"`
	Servers trust.Signed `json:"servers"`
}

// RestoreRequest gives a new server the history of a network that lost its
// servers, one page after the other. The last entry is a list with this server
// alone.
type RestoreRequest struct {
	Code    trust.Key      `json:"code"`
	Network trust.Hash     `json:"network"`
	Head    trust.Hash     `json:"head"` // the last entry of all pages
	From    int            `json:"from"` // the position of the first entry here
	Entries []trust.Signed `json:"entries"`
}

type RestoreResponse struct {
	Done bool `json:"done"` // the server has all of it and serves the network
}

// IntroductionResponse is how a server shows that it belongs to a network to
// somebody who does not know its key.
type IntroductionResponse struct {
	Genesis trust.Signed `json:"genesis"`
	Servers trust.Signed `json:"servers"`
}

// ServerState is what the active server knows about one server.
type ServerState struct {
	trust.Server
	Active  bool `json:"active"`
	Online  bool `json:"online"`
	Current bool `json:"current"` // has a complete copy
	Voter   bool `json:"voter"`   // counts towards the majority that must be online
	Leaving bool `json:"leaving"` // removed from the list, but still needed for now
	// Knock is the version that the server says it runs. Those from before
	// 0.8.0 do not say it.
	Knock string `json:"knock,omitempty"`
}

type ServersResponse struct {
	Servers []ServerState `json:"servers"`
}

type EntryRequest struct {
	Entry trust.Signed `json:"entry"`
}

// JoinBody asks for approval. IDToken shows who is asking, if they signed in.
type JoinBody struct {
	Entry   trust.Signed `json:"entry"`
	IDToken string       `json:"id_token,omitempty"`
}

type PendingResponse struct {
	Requests []JoinBody `json:"requests"`
}

type LogResponse struct {
	Entries []trust.Signed `json:"entries"`
}

type SyncResponse struct {
	Entries       []trust.Signed `json:"entries"`
	Announcements []trust.Signed `json:"announcements"`
	// Epoch changes when another server becomes active, or the same one again
	// after a restart, because announcements are not kept.
	Epoch  string `json:"epoch"`
	Cursor uint64 `json:"cursor"`
}

type Error struct {
	Status  int    `json:"-"`
	Message string `json:"error"`
}

func (e *Error) Error() string { return e.Message }

// IsStatus reports whether err is a server reply with the given HTTP status.
func IsStatus(err error, status int) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == status
}

// Client talks to the network's servers as one identity. It stays with one
// server and moves to the next when that one stops answering.
type Client struct {
	priv ed25519.PrivateKey

	mu      sync.Mutex
	targets []target
	current int
	ahead   time.Duration // how far this clock is ahead of the server's
}

type target struct {
	trust.Server
	http *http.Client
}

// NewClient returns a client that authenticates as priv to servers with pinned keys.
func NewClient(priv ed25519.PrivateKey, servers ...trust.Server) (*Client, error) {
	c := &Client{priv: priv}
	if len(servers) == 0 {
		return nil, errors.New("no server to connect to")
	}
	return c, c.SetServers(servers)
}

// SetServers replaces the servers. Connections to ones that remain are kept.
func (c *Client) SetServers(servers []trust.Server) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	old, now := c.targets, []target(nil)
	current := 0
	for i, s := range servers {
		if j := slices.IndexFunc(old, func(t target) bool { return t.Server == s }); j >= 0 {
			now = append(now, old[j])
			if j == c.current {
				current = i
			}
			continue
		}
		cfg, err := transport.ClientConfig(c.priv, s.Key)
		if err != nil {
			return err
		}
		now = append(now, target{s, &http.Client{
			Timeout: PollTime + 15*time.Second,
			// Following a redirect would let the server aim requests from this
			// device at its local network.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport:     transport.HTTP(cfg),
		}})
	}
	c.targets, c.current = now, current
	for _, t := range old {
		if !slices.Contains(servers, t.Server) {
			t.http.CloseIdleConnections()
		}
	}
	return nil
}

// Next moves on to another server, if there is one. Any of them could withhold
// changes, so it is better not to depend on one for long.
func (c *Client) Next() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.current = (c.current + 1) % len(c.targets)
}

// Server returns the server in use.
func (c *Client) Server() trust.Server {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.targets[c.current].Server
}

// Close drops idle connections.
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, t := range c.targets {
		t.http.CloseIdleConnections()
	}
}

// Unclear reports whether err leaves it open what happened to the request:
// there was no answer, or the servers were just choosing which one is active.
func Unclear(err error) bool {
	var u *unreachable
	var e *Error
	return err != nil && (errors.As(err, &u) || !errors.As(err, &e) || e.Status == http.StatusServiceUnavailable)
}

// Silent reports whether err says nothing about the network, because no server
// of it answered, or only that there is no majority. It is false for an answer
// that cannot be used, and for an error on this computer.
func Silent(err error) bool {
	var u *unreachable
	if errors.As(err, &u) {
		return !slices.ContainsFunc(u.errs, func(e error) bool { return !Silent(e) && !IsStatus(e, http.StatusGone) })
	}
	return errors.As(err, new(*noContact)) || IsStatus(err, http.StatusServiceUnavailable)
}

// fromServer is what came of asking one of several servers.
type fromServer struct {
	addr string
	err  error
}

func (f *fromServer) Error() string { return f.addr + ": " + f.err.Error() }
func (f *fromServer) Unwrap() error { return f.err }

// Waiting returns which of several servers are there, by an error for which
// Silent is true, and only miss the others: more than half have to run.
func Waiting(err error) (addrs []string) {
	var u *unreachable
	if !errors.As(err, &u) {
		return nil
	}
	for _, e := range u.errs {
		if f := new(fromServer); errors.As(e, &f) && IsStatus(f.err, http.StatusServiceUnavailable) {
			addrs = append(addrs, f.addr)
		}
	}
	return addrs
}

// noContact means that a request had no answer, or not from that server.
type noContact struct{ err error }

func (n *noContact) Error() string { return "contacting server: " + n.err.Error() }
func (n *noContact) Unwrap() error { return n.err }

// do sends a request to the current server and, while there is no useful
// answer, to each other one. Requests must therefore be safe to repeat.
func (c *Client) do(ctx context.Context, method, path string, q url.Values, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	c.mu.Lock()
	targets, first := c.targets, c.current
	c.mu.Unlock()
	var errs []error
	for i := range targets {
		t := targets[(first+i)%len(targets)]
		date, err := t.do(ctx, method, path, q, body, out)
		if at, perr := http.ParseTime(date); perr == nil {
			c.mu.Lock()
			c.ahead = time.Since(at)
			c.mu.Unlock()
		}
		if !Unclear(err) && !IsStatus(err, http.StatusGone) {
			c.mu.Lock()
			if j := slices.IndexFunc(c.targets, func(x target) bool { return x.Server == t.Server }); j >= 0 {
				c.current = j
			}
			c.mu.Unlock()
			return err
		}
		if len(targets) == 1 || ctx.Err() != nil {
			return err
		}
		errs = append(errs, &fromServer{t.Addr, err})
	}
	return &unreachable{errs}
}

// unreachable means no server gave a useful answer.
type unreachable struct{ errs []error }

func (u *unreachable) Unwrap() []error { return u.errs }
func (u *unreachable) Error() string {
	var all []string
	for _, e := range u.errs {
		all = append(all, e.Error())
	}
	return "no server could help: " + strings.Join(all, "; ")
}

// do also returns the time at which the server says it answered.
func (t target) do(ctx context.Context, method, path string, q url.Values, in []byte, out any) (date string, err error) {
	var body io.Reader
	if in != nil {
		body = bytes.NewReader(in)
	}
	u := url.URL{Scheme: "https", Host: t.Addr, Path: path, RawQuery: q.Encode()}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return "", err
	}
	resp, err := t.http.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err // without the long address
		}
		return "", &noContact{err}
	}
	defer resp.Body.Close()
	date = resp.Header.Get("Date")
	limit := int64(16 << 20)
	if path == "/v1/introduction" {
		limit = 64 << 10 // whoever that is
	}
	r := io.LimitReader(resp.Body, limit)
	if resp.StatusCode != http.StatusOK {
		e := &Error{Status: resp.StatusCode}
		if json.NewDecoder(io.LimitReader(r, 4096)).Decode(e) != nil || e.Message == "" {
			e.Message = "server replied " + strings.ToLower(http.StatusText(resp.StatusCode))
		}
		// The server is not trusted, and this is shown on a terminal.
		e.Message = strings.Map(func(r rune) rune {
			if unicode.IsPrint(r) {
				return r
			}
			return -1
		}, e.Message)
		return date, e
	}
	if out == nil {
		return date, nil
	}
	return date, json.NewDecoder(r).Decode(out)
}

// CheckClock reports a clock that is too far from the server's, by its last
// answer. The server would refuse what is signed by such a clock, and then it
// is better not to have signed it.
func (c *Client) CheckClock() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d := c.ahead.Abs(); d > trust.MaxClockSkew {
		return fmt.Errorf("your clock and the server's differ by %s; correct it and retry", d.Round(time.Second))
	}
	return nil
}

// Claim creates the network on an unclaimed server.
func (c *Client) Claim(ctx context.Context, code trust.Key, genesis trust.Signed) error {
	return c.do(ctx, "POST", "/v1/claim", nil, ClaimRequest{code, genesis}, nil)
}

// Enlist adds an unclaimed server to an existing network. The server checks that
// an admin of the network signed the list and that it is on it.
func (c *Client) Enlist(ctx context.Context, code trust.Key, genesis, servers trust.Signed) error {
	return c.do(ctx, "POST", "/v1/enlist", nil, EnlistRequest{code, genesis, servers}, nil)
}

// restorePage is about how much of a history goes into one request.
const restorePage = 512 << 10

// CanRestore asks a server whether Restore would work with this code, before
// anything is signed for it. The server keeps nothing.
func (c *Client) CanRestore(ctx context.Context, code trust.Key, genesis trust.Signed) error {
	return c.do(ctx, "POST", "/v1/restore", nil, RestoreRequest{Code: code, Network: trust.EntryHash(genesis), Entries: []trust.Signed{genesis}}, nil)
}

// Restore gives a new server the whole history of a network that has lost its
// servers. Doing it again after an interruption is safe.
func (c *Client) Restore(ctx context.Context, code trust.Key, l *trust.Log) error {
	for all, from := l.Since(0), 0; ; {
		// The first entry goes alone: before the server has seen the code it
		// does not read long requests.
		n, size := 1, 0
		for from > 0 && from+n < len(all) && size < restorePage {
			size += len(all[from+n].Payload) + len(all[from+n].Sig)
			n++
		}
		var r RestoreResponse
		if err := c.do(ctx, "POST", "/v1/restore", nil, RestoreRequest{code, l.ID(), l.Head(), from, all[from : from+n]}, &r); err != nil {
			return err
		}
		if r.Done {
			return nil
		}
		if from += n; from >= len(all) {
			return errors.New("the server took the history and does not serve the network")
		}
	}
}

// Introduction asks the server at this address who says that it is a server of
// the network. If its key is zero, whoever answers is asked, and the result says
// what key they have. The answer is not checked; see trust.Log.Introduces.
// Whoever is there learns neither who asks nor for which network, unless they
// know the network.
func Introduction(ctx context.Context, at trust.Server, network trust.Hash) (r IntroductionResponse, _ trust.Server, err error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if at.Key.IsZero() {
		if at.Key, err = transport.KeyAt(ctx, at.Addr); err != nil {
			return r, at, fmt.Errorf("contacting server: %w", err)
		}
	}
	c, err := NewClient(trust.NewSigningKey(), at)
	if err != nil {
		return r, at, err
	}
	defer c.Close()
	return r, at, c.do(ctx, "GET", "/v1/introduction", url.Values{"for": {trust.Question(network, at.Key).String()}}, nil, &r)
}

// Servers says how each listed server is doing, for admins.
func (c *Client) Servers(ctx context.Context) ([]ServerState, error) {
	var r ServersResponse
	err := c.do(ctx, "GET", "/v1/servers", nil, nil, &r)
	return r.Servers, err
}

// Log fetches entries after the first n. Each page is passed to verify, which
// must reject bad entries, or a hostile server could send them forever.
func (c *Client) Log(ctx context.Context, n int, verify func([]trust.Signed) error) error {
	for { // the server sends long logs in pages
		var r LogResponse
		if err := c.do(ctx, "GET", "/v1/log", url.Values{"from": {strconv.Itoa(n)}}, nil, &r); err != nil {
			return err
		}
		if len(r.Entries) == 0 {
			return nil
		}
		if err := verify(r.Entries); err != nil {
			return err
		}
		n += len(r.Entries)
	}
}

// Submit appends an entry. Status 409 means the caller's log is out of date.
// Submitting an entry that is already in the log succeeds.
func (c *Client) Submit(ctx context.Context, e trust.Signed) error {
	return c.do(ctx, "POST", "/v1/entries", nil, EntryRequest{e}, nil)
}

// SubmitAgain is Submit for an entry that was signed a while ago, and sent
// then without a clear answer. An admin's may be of any age.
func (c *Client) SubmitAgain(ctx context.Context, e trust.Signed) error {
	return c.do(ctx, "POST", "/v1/entries", url.Values{"again": {"1"}}, EntryRequest{e}, nil)
}

// SignIn returns how people can sign in, from the log entry with this hash.
func (c *Client) SignIn(ctx context.Context, id trust.Hash) (trust.SignIn, error) {
	var r EntryRequest
	if err := c.do(ctx, "GET", "/v1/sign-in", url.Values{"id": {id.String()}}, nil, &r); err != nil {
		return trust.SignIn{}, err
	}
	return trust.OpenSignIn(id, r.Entry)
}

// RequestJoin asks an admin to approve this device.
func (c *Client) RequestJoin(ctx context.Context, req trust.Signed, idToken string) error {
	return c.do(ctx, "POST", "/v1/join", nil, JoinBody{req, idToken}, nil)
}

// Pending lists devices waiting for approval.
func (c *Client) Pending(ctx context.Context) ([]JoinBody, error) {
	var r PendingResponse
	err := c.do(ctx, "GET", "/v1/pending", nil, nil, &r)
	return r.Requests, err
}

// Announcements lists the latest signed announcement of each device, for admins.
func (c *Client) Announcements(ctx context.Context) ([]trust.Signed, error) {
	var r LogResponse
	err := c.do(ctx, "GET", "/v1/announcements", nil, nil, &r)
	return r.Entries, err
}

// Announce publishes a signed announcement.
func (c *Client) Announce(ctx context.Context, a trust.Signed) error {
	return c.do(ctx, "POST", "/v1/announce", nil, EntryRequest{a}, nil)
}

// Sync waits for entries or announcements newer than the given position.
func (c *Client) Sync(ctx context.Context, n int, epoch string, cursor uint64) (r SyncResponse, err error) {
	err = c.do(ctx, "GET", "/v1/sync", url.Values{
		"from": {strconv.Itoa(n)}, "epoch": {epoch}, "cursor": {strconv.FormatUint(cursor, 10)},
	}, nil, &r)
	return r, err
}
