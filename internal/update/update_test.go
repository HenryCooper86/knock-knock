package update

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func file(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The list and the signature are those of release 0.6.0, made with the key in
// the chip of a Mac. If this fails, nobody can update.
func TestTheRealRelease(t *testing.T) {
	list, sig := file(t, "SHA256SUMS"), file(t, "SHA256SUMS.sig")
	if err := Verify(signers, list, sig); err != nil {
		t.Fatal(err)
	}
	r, err := read(string(list))
	if err != nil || r.Version != "0.6.0" || len(r.sums) != 18 || r.sums["knk_0.6.0_amd64.deb"] != "eee08b5f1771cd77b2213fde2174a1c2f463a0ee832405ee3dacf61cceaf1afb" {
		t.Errorf("%+v %v", r, err)
	}
	for i := range list {
		changed := bytes.Clone(list)
		changed[i] ^= 1
		if Verify(signers, changed, sig) == nil {
			t.Fatalf("accepts a list with byte %d changed", i)
		}
	}
	block, _ := pem.Decode(sig)
	for i := range block.Bytes {
		changed := bytes.Clone(block.Bytes)
		changed[i] ^= 1
		if Verify(signers, list, pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: changed})) == nil {
			t.Fatalf("accepts a signature with byte %d changed", i)
		}
		if Verify(signers, list, pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes[:i]})) == nil {
			t.Fatalf("accepts the first %d bytes of a signature", i)
		}
	}
}

// key signs as ssh-keygen does.
type key struct{ ssh.Signer }

func newKey(t *testing.T) key {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return key{s}
}

func (k key) line() string {
	return "release@knock-knock namespaces=\"knock-release\" " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey()))) + " a key\n"
}

func (k key) sign(t *testing.T, purpose string, list []byte) []byte {
	sum := sha512.Sum512(list)
	s, err := k.Sign(rand.Reader, ssh.Marshal(signed{magic, purpose, "", "sha512", sum[:]}))
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "SSH SIGNATURE", Bytes: ssh.Marshal(signature{magic, 1, k.PublicKey().Marshal(), purpose, "", "sha512", ssh.Marshal(s)})})
}

func TestVerify(t *testing.T) {
	ours, spare, other := newKey(t), newKey(t), newKey(t)
	signers := []byte("# keys\n" + ours.line() + spare.line() + "# " + other.line())
	list := []byte("the list")
	for _, k := range []key{ours, spare} {
		if err := Verify(signers, list, k.sign(t, purpose, list)); err != nil {
			t.Error(err)
		}
	}
	for what, sig := range map[string][]byte{
		"is by the key SHA256:":   other.sign(t, purpose, list), // it is only in a comment
		"for something else":      ours.sign(t, "test", list),
		"ssh: signature did not":  ours.sign(t, purpose, []byte("another list")),
		"the signature cannot be": []byte("-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n"),
	} {
		if err := Verify(signers, list, sig); err == nil || !strings.Contains(err.Error(), what) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if Verify(nil, list, ours.sign(t, purpose, list)) == nil || Verify(signers, list, nil) == nil {
		t.Error("accepts a release without keys, or without a signature")
	}
}

// Whatever ssh-keygen would not take for a key of ours, this does not either.
func TestListOfKeys(t *testing.T) {
	ours, other := newKey(t), newKey(t)
	list := []byte("the list")
	sig := ours.sign(t, purpose, list)
	bare := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ours.PublicKey())))
	blob := strings.Fields(bare)[1]
	for line, want := range map[string]bool{
		ours.line(): true,
		"\n# a comment\n  " + ours.line() + other.line(): true,
		" \t# " + ours.line():                            false,
		bare + "\n":                                      false,
		"somebody@else namespaces=\"knock-release\" " + bare + "\n":                             false,
		"release@knock-knock namespaces=\"git\" " + bare + "\n":                                 false,
		"release@knock-knock " + bare + " of 2027\n":                                            false,
		"release@knock-knock namespaces=\"knock-release\",valid-before=\"2020\" " + bare + "\n": false,
		"release@knock-knock cert-authority,namespaces=\"knock-release\" " + bare + "\n":        false,
		"release@knock-knock namespaces=\"knock-release\" ssh-rsa " + blob + "\n":               false,
		strings.TrimSpace(other.line()) + " in place of " + blob + "\n":                         false,
		ours.line() + "something else\n":                                                        false,
	} {
		if err := Verify([]byte(line), list, sig); (err == nil) != want {
			t.Errorf("%q: %v", line, err)
		}
	}
}

// A key in a chip signs more than it is given: that somebody was there.
func TestNobodyTouchedTheKey(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := private.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	const kind = "sk-ecdsa-sha2-nistp256@openssh.com"
	public := ssh.Marshal(struct {
		Kind, Curve string
		Point       []byte
		App         string
	}{kind, "nistp256", point, "ssh:"})
	parsed, err := ssh.ParsePublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	list := []byte("the list")
	sum := sha512.Sum512(list)
	message := sha256.Sum256(ssh.Marshal(signed{magic, purpose, "", "sha512", sum[:]}))
	app := sha256.Sum256([]byte("ssh:"))
	for flags, want := range map[byte]bool{0x01: true, 0x21: true, 0x00: false, 0x20: false} {
		more := binary.BigEndian.AppendUint32([]byte{flags}, 1)
		digest := sha256.Sum256(append(append(app[:len(app):len(app)], more...), message[:]...))
		r, s, err := ecdsa.Sign(rand.Reader, private, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		by := append(ssh.Marshal(struct {
			Kind string
			Blob []byte
		}{kind, ssh.Marshal(struct{ R, S *big.Int }{r, s})}), more...)
		sig := pem.EncodeToMemory(&pem.Block{Type: "SSH SIGNATURE", Bytes: ssh.Marshal(signature{magic, 1, public, purpose, "", "sha512", by})})
		if err := Verify([]byte("release@knock-knock namespaces=\"knock-release\" "+string(ssh.MarshalAuthorizedKey(parsed))), list, sig); (err == nil) != want {
			t.Errorf("flags %#x: %v", flags, err)
		}
	}
}

func TestRead(t *testing.T) {
	sum := strings.Repeat("0a", 32)
	for list, want := range map[string]string{
		sum + "  knk_1.2.3_source.tar.gz\n":      "",
		"":                                       "does not say which version",
		sum + "  knk_1.2.3_linux_amd64.tar.gz\n": "does not say which version",
		sum + "  knk_1.2.3_source.tar.gz\n" + sum + "  knk_1.2.4_source.tar.gz\n":    "two versions",
		sum + "  ../knk_1.2.3_source.tar.gz\n":                                       "a line that is none",
		sum + " *knk_1.2.3_source.tar.gz\n":                                          "a line that is none",
		strings.ToUpper(sum) + "  knk_1.2.3_source.tar.gz\n":                         "a line that is none",
		sum + "  knk_1.2.3_source.tar.gz\n\n":                                        "a line that is none",
		sum + "  knk_1.2.3-evil_source.tar.gz\n" + sum + "  knk_1.2_source.tar.gz\n": "does not say which version",
	} {
		if r, err := read(list); want == "" && (err != nil || r.Version != "1.2.3") || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: %+v %v", list, r, err)
		}
	}
}

// hub stands in for GitHub.
func hub(t *testing.T, h http.HandlerFunc) {
	s := httptest.NewServer(h)
	was, keys, rest, wait := base, signers, pause, patience
	base, pause = s.URL, time.Millisecond
	t.Cleanup(func() { s.CloseClientConnections(); s.Close(); base, signers, pause, patience = was, keys, rest, wait })
}

func TestLatest(t *testing.T) {
	ours, other := newKey(t), newKey(t)
	program := bytes.Repeat([]byte("knk"), 100_000)
	list := fmt.Appendf(nil, "%x  knk_1.2.3_source.tar.gz\n%x  swapped\n", sha256.Sum256(program), sha256.Sum256(program))
	by := ours
	hub(t, func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("User-Agent"); a != "knk" {
			t.Errorf("says %q about itself", a)
		}
		switch r.URL.Path {
		case "/latest/download/SHA256SUMS", "/download/v1.2.3/SHA256SUMS", "/download/v1.2.4/SHA256SUMS":
			w.Write(list)
		case "/latest/download/SHA256SUMS.sig", "/download/v1.2.3/SHA256SUMS.sig", "/download/v1.2.4/SHA256SUMS.sig":
			w.Write(by.sign(t, purpose, list))
		case "/download/v1.2.3/knk_1.2.3_source.tar.gz":
			w.Header().Set("Content-Length", fmt.Sprint(len(program)))
			w.Write(program)
		case "/download/v1.2.3/swapped":
			w.Write([]byte("something else"))
		default:
			http.NotFound(w, r)
		}
	})
	signers = []byte(ours.line())
	r, err := Latest(t.Context())
	if err != nil || r.Version != "1.2.3" {
		t.Fatal(r, err)
	}
	var last, size int64
	b, err := r.Download(t.Context(), "knk_1.2.3_source.tar.gz", func(d, s int64) { last, size = d, s })
	if err != nil || !bytes.Equal(b, program) || last != int64(len(program)) || size != last {
		t.Errorf("%d bytes, told %d of %d, %v", len(b), last, size, err)
	}
	if b, err := r.Download(t.Context(), "swapped", nil); err == nil || b != nil || !strings.Contains(err.Error(), "not the file that was signed") {
		t.Errorf("%q %v", b, err)
	}
	for v, want := range map[string]string{"1.2.3": "", "1.2.4": "in place of 1.2.4", "1.2.5": "404"} {
		if r, err := At(t.Context(), v); want == "" && (err != nil || r.Version != v) || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %+v %v", v, r, err)
		}
	}
	if _, err := r.Download(t.Context(), "another", nil); err == nil || !strings.Contains(err.Error(), "has no file") {
		t.Error(err)
	}
	by = other
	if _, err := Latest(t.Context()); err == nil || !strings.Contains(err.Error(), "not signed with a key that this program knows") {
		t.Error(err)
	}
	base += "/nothing"
	if _, err := Latest(t.Context()); err == nil || !strings.Contains(err.Error(), "404") {
		t.Error(err)
	}
}

// A connection that breaks is taken up again where it was.
func TestDownloadGoesOn(t *testing.T) {
	data := make([]byte, 300_000)
	rand.Read(data)
	for name, c := range map[string]struct {
		ranges bool
		breaks int32
		want   bool
	}{"goes on": {true, 3, true}, "starts again": {false, 3, true}, "gives up": {true, attempts, false}} {
		t.Run(name, func(t *testing.T) {
			var asked, sent atomic.Int32
			hub(t, func(w http.ResponseWriter, r *http.Request) {
				n, from := asked.Add(1), 0
				if c.ranges && r.Header.Get("Range") != "" {
					fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-", &from)
				}
				w.Header().Set("Content-Length", fmt.Sprint(len(data)-from))
				if from > 0 {
					w.WriteHeader(http.StatusPartialContent)
				}
				rest := data[from:]
				if n <= c.breaks {
					rest = rest[:40_000] // less than was said, so the connection breaks
				}
				m, _ := w.Write(rest)
				sent.Add(int32(m))
			})
			var got bytes.Buffer
			err := get(t.Context(), base, maxFile, &got, nil)
			if (err == nil) != c.want || c.want && !bytes.Equal(got.Bytes(), data) {
				t.Errorf("%d bytes, %v", got.Len(), err)
			}
			if c.ranges && c.want && sent.Load() != int32(len(data)) {
				t.Errorf("sent %d bytes for %d", sent.Load(), len(data))
			}
		})
	}
}

// A very small Linux has no list of certificate authorities, and then no site
// can show who it is.
func TestNoAuthorities(t *testing.T) {
	var asked atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.Config.ConnState = func(_ net.Conn, to http.ConnState) {
		if to == http.StateNew {
			asked.Add(1)
		}
	}
	s.StartTLS()
	defer s.Close()
	var b bytes.Buffer
	err := get(t.Context(), s.URL, maxFile, &b, nil)
	if err == nil || strings.Contains(err.Error(), "ca-certificates") != (runtime.GOOS == "linux") {
		t.Errorf("says %v", err)
	}
	if asked.Load() != 1 {
		t.Errorf("asked %d times, and no other answer can come", asked.Load())
	}
}

func TestDownloadEnds(t *testing.T) {
	silent := make(chan struct{})
	hub(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/endless" {
			for b := make([]byte, 1000); ; {
				if _, err := w.Write(b); err != nil {
					return
				}
			}
		}
		w.Write([]byte("a little"))
		w.(http.Flusher).Flush()
		select {
		case <-silent:
		case <-r.Context().Done():
		}
	})
	defer close(silent)
	var b bytes.Buffer
	if err := get(t.Context(), base+"/endless", 100_000, &b, nil); err == nil || !strings.Contains(err.Error(), "larger") || b.Len() > 200_000 {
		t.Error(b.Len(), err)
	}
	patience = 50 * time.Millisecond
	if err := get(t.Context(), base+"/silent", maxFile, &b, nil); !errors.Is(err, errStill) {
		t.Error(err)
	}
	patience = time.Minute
	ctx, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	if err := get(ctx, base+"/silent", maxFile, &b, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Error(err)
	}
}
