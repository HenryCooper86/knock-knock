package flow

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"net/url"
	"strings"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/stream"
)

// from is the line under a message that says where it comes from.
func (m Message) from() string {
	return fmt.Sprintf("From knock on %s, network %s. Workflow: %s.", m.Event.Reporter, m.Event.Network, m.Flow)
}

// Send passes a message on. An error that is a stream.Rejected says that the
// channel refuses this message for good, and trying again is no use. What
// went wrong is said without the channel's address, key or password, also
// when the other side repeats one in its answer.
func (c Channel) Send(ctx context.Context, m Message) error {
	err := c.send(ctx, m)
	if err == nil {
		return nil
	}
	hide := []string{c.Secret, c.Sign, base64.StdEncoding.EncodeToString([]byte(c.Secret)),
		base64.StdEncoding.EncodeToString([]byte("\x00" + c.User + "\x00" + c.Secret))}
	if c.Kind != "email" {
		hide = append(hide, c.URL)
		if u, err := url.Parse(c.URL); err == nil {
			hide = append(hide, u.RequestURI(), u.Path, u.RawQuery)
		}
	}
	text := stream.Hide(err.Error(), hide...)
	if no := (stream.Rejected{}); errors.As(err, &no) {
		return stream.Reject(text)
	}
	return errors.New(text)
}

func (c Channel) send(ctx context.Context, m Message) error {
	ctx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	switch c.Kind {
	case "slack":
		b, err := json.Marshal(map[string]string{"text": m.Text + "\n" + m.from()})
		if err != nil {
			return err
		}
		return stream.PostJSON(ctx, c.URL, b, nil)
	case "web":
		b, err := json.Marshal(struct {
			Source string `json:"source"`
			Message
		}{"knock", m})
		if err != nil {
			return err
		}
		h := map[string]string{}
		if c.Secret != "" {
			h["Authorization"] = c.Secret
			if !strings.Contains(c.Secret, " ") {
				h["Authorization"] = "Bearer " + c.Secret
			}
		}
		if c.Sign != "" {
			mac := hmac.New(sha256.New, []byte(c.Sign))
			mac.Write(b)
			h["X-Knock-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
		}
		return stream.PostJSON(ctx, c.URL, b, h)
	case "email":
		return c.mail(ctx, m)
	}
	return fmt.Errorf("%q is not a kind of channel", c.Kind)
}

// mail sends a message through the channel's mail server. The password is
// given only over an encrypted connection, unless the server is on this
// computer or its own network, or the channel says plain.
func (c Channel) mail(ctx context.Context, m Message) error {
	u, err := url.Parse(c.URL)
	if err != nil {
		return err
	}
	host := u.Hostname()
	failed := func(err error) error { return fmt.Errorf("the mail server %s: %w", host, err) }
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return fmt.Errorf("the mail server %s did not answer: %w", host, err)
	}
	defer conn.Close()
	if t, ok := ctx.Deadline(); ok {
		conn.SetDeadline(t)
	}
	// A program that is stopping does not wait for a slow mail server.
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	secure := u.Scheme == "smtps"
	if secure {
		conn = tls.Client(conn, &tls.Config{ServerName: host})
	}
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		return failed(err)
	}
	defer cl.Close()
	if !secure {
		if ok, _ := cl.Extension("STARTTLS"); ok {
			if err := cl.StartTLS(&tls.Config{ServerName: host}); err != nil {
				return failed(err)
			}
			secure = true
		}
	}
	if !secure && !c.Plain && !stream.Local(host) {
		return fmt.Errorf("the mail server %s offers no encryption, so the message and the password would be readable on the way. Use another server, or allow sending without encryption", host)
	}
	if c.User != "" {
		auth := smtp.PlainAuth("", c.User, c.Secret, host)
		if !secure {
			auth = plain{c.User, c.Secret} // allowed above: a server here, or plain was asked for
		}
		if err := cl.Auth(auth); err != nil {
			return failed(err)
		}
	}
	if err := cl.Mail(c.From); err != nil {
		return failed(err)
	}
	for _, to := range c.To {
		if err := cl.Rcpt(to); err != nil {
			return failed(err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return failed(err)
	}
	subject, _, _ := strings.Cut(m.Text, "\n")
	if r := []rune(subject); len(r) > 120 {
		subject = string(r[:119]) + "…"
	}
	id := make([]byte, 12)
	rand.Read(id)
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@knock>\r\n", c.From, strings.Join(c.To, ", "),
		mime.QEncoding.Encode("utf-8", "knock: "+subject), time.Now().Format(time.RFC1123Z), hex.EncodeToString(id))
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	q := quotedprintable.NewWriter(&b)
	q.Write([]byte(strings.ReplaceAll(m.Text+"\n\n"+m.from()+"\n", "\n", "\r\n")))
	q.Close()
	if _, err := w.Write(b.Bytes()); err != nil {
		return failed(err)
	}
	if err := w.Close(); err != nil {
		return failed(err)
	}
	// The server took the message. One that hangs up before the goodbye has
	// still taken it, and sending again would deliver it twice.
	cl.Quit()
	return nil
}

// plain signs in without checking that the connection is encrypted. The
// caller has decided that it may.
type plain struct{ user, password string }

func (p plain) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "PLAIN", []byte("\x00" + p.user + "\x00" + p.password), nil
}

func (p plain) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("the mail server asked for more than a password")
	}
	return nil, nil
}
