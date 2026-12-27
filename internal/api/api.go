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
	"strconv"
	"strings"
	"time"
	"unicode"

	"knock-knock/internal/transport"
	"knock-knock/internal/trust"
)

// PollTime is how long the server holds a sync request open when nothing changes.
const PollTime = 25 * time.Second

type ClaimRequest struct {
	Code  trust.Key    `json:"code"`
	Entry trust.Signed `json:"entry"`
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
	// Epoch changes when the server restarts, which loses announcements.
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

// Client talks to a server as one identity.
type Client struct {
	addr string
	http *http.Client
}

// NewClient returns a client that authenticates as priv to the pinned server.
func NewClient(addr string, server trust.Key, priv ed25519.PrivateKey) (*Client, error) {
	cfg, err := transport.ClientConfig(priv, server)
	if err != nil {
		return nil, err
	}
	return &Client{addr: addr, http: &http.Client{
		Timeout: PollTime + 15*time.Second,
		// Following a redirect would let the server aim requests from this
		// device at its local network.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig:     cfg,
			TLSHandshakeTimeout: 10 * time.Second,
			IdleConnTimeout:     90 * time.Second,
		},
	}}, nil
}

// Close drops idle connections.
func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) do(ctx context.Context, method, path string, q url.Values, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	u := url.URL{Scheme: "https", Host: c.addr, Path: path, RawQuery: q.Encode()}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("contacting server: %w", err)
	}
	defer resp.Body.Close()
	r := io.LimitReader(resp.Body, 16<<20)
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
		return e
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(r).Decode(out)
}

// Claim creates the network on an unclaimed server.
func (c *Client) Claim(ctx context.Context, code trust.Key, genesis trust.Signed) error {
	return c.do(ctx, "POST", "/v1/claim", nil, ClaimRequest{code, genesis}, nil)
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
func (c *Client) Submit(ctx context.Context, e trust.Signed) error {
	return c.do(ctx, "POST", "/v1/entries", nil, EntryRequest{e}, nil)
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
