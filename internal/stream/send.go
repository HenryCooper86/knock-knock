package stream

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/version"
)

// A request carries a key, so it is never sent on to another address than
// the one that was configured.
var client = &http.Client{
	Timeout:       20 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// datadogHost is the logs intake of a site. Tests point it elsewhere.
var datadogHost = func(site string) string { return "https://http-intake.logs." + site }

// Rejected is the error for events that a destination refuses for good:
// sending the same again cannot help.
type Rejected struct{ error }

// Reject makes the error for something a destination refuses for good.
func Reject(why string) error { return Rejected{errors.New(why)} }

// Send delivers events to one destination, all or none as far as the
// destination tells. What went wrong is said without the destination's keys,
// also when the other side repeats one in its answer.
func Send(ctx context.Context, d Dest, events []Event) error {
	err := send(ctx, d, events)
	if err == nil {
		return nil
	}
	text := err.Error()
	for _, secret := range []string{d.Secret, d.Sign, base64.StdEncoding.EncodeToString([]byte(d.Secret))} {
		if len(secret) >= 4 {
			text = strings.ReplaceAll(text, secret, "…")
		}
	}
	text = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, text)
	if no := (Rejected{}); errors.As(err, &no) {
		return Rejected{errors.New(text)}
	}
	return errors.New(text)
}

func send(ctx context.Context, d Dest, events []Event) error {
	switch d.Kind {
	case "datadog":
		return sendDatadog(ctx, d, events)
	case "elastic":
		return sendElastic(ctx, d, events)
	case "http":
		return sendHTTP(ctx, d, events)
	case "wazuh", "syslog":
		return sendSyslog(ctx, d, events)
	case "file":
		return sendFile(d, events)
	}
	return fmt.Errorf("%q is not a kind of destination", d.Kind)
}

// post sends a body and reads the answer. Anything but a 2xx is an error
// that says what the other side said.
func post(ctx context.Context, to, contentType string, body []byte, header map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", to, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "knock/"+version.Knock)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := client.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) { // without the address, which is said elsewhere
			err = u.Err
		}
		return nil, fmt.Errorf("%s did not answer: %w", req.URL.Host, err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode/100 != 2 {
		// The other side may repeat what it was sent. A key or the secret
		// part of an address is taken out before the answer is cut short,
		// so that no half of one is left.
		said := Hide(strings.Join(strings.Fields(string(out)), " "), carried(req)...)
		if len(said) > 200 {
			said = said[:200] + "…"
		}
		why := map[int]string{401: " (the key was not accepted)", 403: " (the key may not do this)", 404: " (nothing is at this address)", 429: " (too many requests; knock tries again later)"}[res.StatusCode]
		err := fmt.Errorf("%s answered %s%s %s", req.URL.Host, res.Status, why, said)
		// These say that what was sent is wrong, not that now is a bad time.
		if res.StatusCode == 400 || res.StatusCode == 413 || res.StatusCode == 422 {
			return out, Rejected{err}
		}
		return out, err
	}
	return out, nil
}

// carried lists what a request holds that an answer must not repeat: the
// values of its headers, and the path and question of its address, which is
// where a chat's webhook keeps its key.
func carried(req *http.Request) []string {
	var out []string
	for k, v := range req.Header {
		if k == "Content-Type" || k == "User-Agent" {
			continue
		}
		for _, v := range v {
			out = append(out, v)
			if _, rest, ok := strings.Cut(v, " "); ok {
				out = append(out, rest)
			}
			if _, sum, ok := strings.Cut(v, "="); ok {
				out = append(out, sum)
			}
		}
	}
	out = append(out, req.URL.RequestURI(), req.URL.EscapedPath(), req.URL.Path, req.URL.RawQuery)
	for _, part := range strings.FieldsFunc(req.URL.Path+"&"+req.URL.RawQuery, func(r rune) bool { return r == '/' || r == '&' || r == '=' }) {
		if len(part) >= 8 {
			out = append(out, part)
		}
	}
	if u := req.URL.User; u != nil {
		pw, _ := u.Password()
		out = append(out, u.Username(), pw)
	}
	return out
}

// Hide takes secrets out of a text, the longest first, and what is left of
// control characters. A secret of fewer than four characters is too short to
// tell from ordinary text.
func Hide(text string, secrets ...string) string {
	secrets = slices.Clone(secrets)
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, secret := range secrets {
		if len(secret) >= 4 {
			text = strings.ReplaceAll(text, secret, "…")
		}
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, text)
}

// PostJSON sends one JSON document to an address, as the destinations here
// do: with knock's name, a time limit, and an answer that is read as an
// error unless it says the document was taken.
func PostJSON(ctx context.Context, to string, body []byte, header map[string]string) error {
	_, err := post(ctx, to, "application/json", body, header)
	return err
}

// Datadog takes an array of logs. It rejects a log whose own time is more
// than 18 hours old, so an old change is sent without one and keeps its time
// in knock.time.
func sendDatadog(ctx context.Context, d Dest, events []Event) error {
	type entry struct {
		Source    string `json:"ddsource"`
		Tags      string `json:"ddtags"`
		Host      string `json:"hostname"`
		Service   string `json:"service"`
		Message   string `json:"message"`
		Status    string `json:"status"`
		Timestamp int64  `json:"timestamp,omitempty"`
		Knock     Event  `json:"knock"`
	}
	logs := make([]entry, 0, len(events))
	for _, e := range events {
		l := entry{"knock", "network:" + e.Network + ",kind:" + e.Kind, e.Reporter, "knock", e.Text, map[string]string{"warning": "warn", "critical": "critical"}[e.Severity], 0, e}
		if l.Status == "" {
			l.Status = "info"
		}
		if time.Since(e.Time) < 17*time.Hour {
			l.Timestamp = e.Time.UnixMilli()
		}
		logs = append(logs, l)
	}
	b, err := json.Marshal(logs)
	if err != nil {
		return err
	}
	_, err = post(ctx, datadogHost(d.Site)+"/api/v2/logs", "application/json", b, map[string]string{"DD-API-KEY": d.Secret, "Accept": "application/json"})
	return err
}

// Elasticsearch takes them in bulk. Each is created under the event's own
// id, so one that is sent twice is stored once. "create" is the only action
// a data stream accepts.
func sendElastic(ctx context.Context, d Dest, events []Event) error {
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	for _, e := range events {
		kind := "event"
		if e.Kind == Alarm {
			kind = "alert"
		}
		enc.Encode(map[string]any{"create": map[string]string{"_id": e.ID}})
		enc.Encode(map[string]any{
			"@timestamp": e.Time.UTC().Format(time.RFC3339Nano), "message": e.Text,
			"event":    map[string]any{"kind": kind, "action": e.Kind + "-" + e.Action, "provider": "knock", "id": e.ID},
			"log":      map[string]string{"level": e.Severity},
			"observer": map[string]string{"name": e.Reporter, "vendor": "knock-knock", "version": version.Knock},
			"network":  map[string]string{"name": e.Network},
			"knock":    e,
		})
	}
	auth := "ApiKey " + d.Secret
	if strings.Contains(d.Secret, ":") { // user:password; an API key is given in its encoded form, which has no colon
		auth = "Basic " + base64.StdEncoding.EncodeToString([]byte(d.Secret))
	}
	out, err := post(ctx, strings.TrimRight(d.URL, "/")+"/"+url.PathEscape(d.Index)+"/_bulk", "application/x-ndjson", body.Bytes(), map[string]string{"Authorization": auth})
	if err != nil {
		return err
	}
	var r struct {
		Errors bool `json:"errors"`
		Items  []map[string]struct {
			Status int `json:"status"`
			Error  struct {
				Type   string `json:"type"`
				Reason string `json:"reason"`
			} `json:"error"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return fmt.Errorf("Elasticsearch gave an answer that cannot be read: %w", err)
	}
	if len(r.Items) != len(events) {
		return fmt.Errorf("Elasticsearch answered for %d of %d events", len(r.Items), len(events))
	}
	for _, item := range r.Items {
		for _, x := range item {
			// 409 means it is there already: it was sent before.
			if x.Status/100 != 2 && x.Status != 409 {
				err := fmt.Errorf("Elasticsearch refused an event: %s: %s", x.Error.Type, x.Error.Reason)
				if x.Status/100 == 4 && x.Status != 429 {
					return Rejected{err}
				}
				return err
			}
		}
	}
	return nil
}

// Any endpoint gets one object with the events in it. With a shared secret,
// the request carries a signature of its body that the endpoint can check.
func sendHTTP(ctx context.Context, d Dest, events []Event) error {
	b, err := json.Marshal(struct {
		Source string  `json:"source"`
		Events []Event `json:"events"`
	}{"knock", events})
	if err != nil {
		return err
	}
	h := map[string]string{}
	if d.Secret != "" {
		h["Authorization"] = d.Secret
		if !strings.Contains(d.Secret, " ") {
			h["Authorization"] = "Bearer " + d.Secret
		}
	}
	if d.Sign != "" {
		mac := hmac.New(sha256.New, []byte(d.Sign))
		mac.Write(b)
		h["X-Knock-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	_, err = post(ctx, d.URL, "application/json", b, h)
	return err
}

// syslogLine is one event as a syslog message whose text is JSON. Wazuh gets
// the older form (RFC 3164), which its documentation asks for; other
// collectors get RFC 5424.
func syslogLine(kind string, e Event) string {
	severity := map[string]int{"warning": 4, "critical": 2}[e.Severity]
	if severity == 0 {
		severity = 6
	}
	pri := 16*8 + severity // facility local0
	msg, _ := json.Marshal(map[string]Event{"knock": e})
	host := e.Reporter
	if host == "" {
		host = "-"
	}
	if kind == "wazuh" {
		return fmt.Sprintf("<%d>%s %s knock: %s", pri, e.Time.Format(time.Stamp), host, msg)
	}
	return fmt.Sprintf("<%d>1 %s %s knock - %s - %s", pri, e.Time.UTC().Format("2006-01-02T15:04:05.000Z"), host, e.Kind, msg)
}

func sendSyslog(ctx context.Context, d Dest, events []Event) error {
	u, err := url.Parse(d.URL)
	if err != nil {
		return err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var c net.Conn
	if u.Scheme == "tls" {
		c, err = (&tls.Dialer{NetDialer: dialer}).DialContext(ctx, "tcp", u.Host)
	} else {
		c, err = dialer.DialContext(ctx, u.Scheme, u.Host)
	}
	if err != nil {
		return fmt.Errorf("%s cannot be reached: %w", u.Host, err)
	}
	defer c.Close()
	hearRefusals(c)
	c.SetDeadline(time.Now().Add(20 * time.Second))
	for _, e := range events {
		line := syslogLine(d.Kind, e)
		switch {
		case u.Scheme == "udp": // a datagram is one message as it is
		case u.Scheme == "tls" && d.Kind == "syslog":
			line = fmt.Sprintf("%d %s", len(line), line) // RFC 5425 counts the bytes
		default:
			line += "\n" // one message a line
		}
		if _, err := io.WriteString(c, line); err != nil {
			return fmt.Errorf("%s did not take an event: %w", u.Host, err)
		}
	}
	// Syslog never answers, so "written" is not "arrived". What can be learnt
	// is learnt: a connection that the other side drops instead of closing,
	// and a port that a computer says is closed.
	one := make([]byte, 1)
	if u.Scheme == "udp" {
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if _, err := c.Read(one); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			return fmt.Errorf("%s does not take syslog on this port: %w", u.Host, err)
		}
		return nil
	}
	if half, ok := c.(interface{ CloseWrite() error }); ok {
		half.CloseWrite()
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(one); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("%s dropped the connection before it took the events: %w", u.Host, err)
	}
	return nil
}

// Confirms reports whether a destination can tell that events arrived. Over
// UDP nothing can.
func (d Dest) Confirms() bool {
	return !((d.Kind == "wazuh" || d.Kind == "syslog") && strings.HasPrefix(d.URL, "udp://"))
}

// A file gets one event a line. It is opened each time, so a program that
// rotates logs can move it away.
func sendFile(d Dest, events []Event) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, e := range events {
		enc.Encode(e)
	}
	// Without waiting: a pipe that nobody reads would hold this up for ever.
	f, err := os.OpenFile(d.URL, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NONBLOCK, 0o640)
	if err != nil {
		return err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return errors.Join(fmt.Errorf("%s is not a file that events can be added to", d.URL), err)
	}
	_, err = f.Write(b.Bytes())
	return errors.Join(err, f.Close())
}
