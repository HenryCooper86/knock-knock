// Package update finds the newest release of knock and gets files from it. It
// believes nothing that GitHub says: a release counts only if its list of
// checksums is signed by a release key, and a file only if it is on that list.
// The keys are part of this program, so whoever takes over the account on
// GitHub cannot bring others.
//
// What it cannot see is a newer release that is kept from it.
package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

//go:embed signers
var signers []byte

// base is where the releases are. Only tests have another place.
var base = "https://github.com/HenryCooper86/knock-knock/releases"

const (
	purpose  = "knock-release" // what the release key signs, and nothing else
	maxList  = 1 << 20
	maxFile  = 256 << 20
	attempts = 5
)

// patience is how long a download may stand still.
var patience = 30 * time.Second

// Release is one whose signature was checked.
type Release struct {
	Version string
	sums    map[string]string // of its files, in hexadecimal
}

// Latest asks GitHub for the newest release, and checks its signature.
func Latest(ctx context.Context) (*Release, error) {
	return find(ctx, "the newest release", "/latest/download/")
}

// At finds the release of one version, as for going back to it.
func At(ctx context.Context, version string) (*Release, error) {
	r, err := find(ctx, "release "+version, "/download/v"+version+"/")
	if err == nil && r.Version != version {
		return nil, fmt.Errorf("GitHub gave release %s in place of %s", r.Version, version)
	}
	return r, err
}

func find(ctx context.Context, what, where string) (*Release, error) {
	var sums, sig bytes.Buffer
	for name, to := range map[string]*bytes.Buffer{"SHA256SUMS": &sums, "SHA256SUMS.sig": &sig} {
		if err := get(ctx, base+where+name, maxList, to, nil); err != nil {
			return nil, fmt.Errorf("asking GitHub for %s: %w", what, err)
		}
	}
	if err := Verify(signers, sums.Bytes(), sig.Bytes()); err != nil {
		return nil, fmt.Errorf("%s on GitHub is not signed with a key that this program knows, so nothing was downloaded: %w; if the key was changed, https://knock.bionicloud.net says so", what, err)
	}
	return read(sums.String())
}

var (
	sumLine = regexp.MustCompile(`^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)$`)
	source  = regexp.MustCompile(`^knk_(\d+\.\d+\.\d+)_source\.tar\.gz$`)
)

// read takes the list of a release apart. The version is in the names of the
// files, so it is signed too.
func read(list string) (*Release, error) {
	r := &Release{sums: map[string]string{}}
	for line := range strings.Lines(list) {
		m := sumLine.FindStringSubmatch(strings.TrimSuffix(line, "\n"))
		if m == nil {
			return nil, fmt.Errorf("the list of the release has a line that is none: %q", line)
		}
		r.sums[m[2]] = m[1]
		if v := source.FindStringSubmatch(m[2]); v != nil {
			if r.Version != "" {
				return nil, errors.New("the list of the release names two versions")
			}
			r.Version = v[1]
		}
	}
	if r.Version == "" {
		return nil, errors.New("the list of the release does not say which version it is")
	}
	return r, nil
}

// Download returns a file of the release, if it is the one that was signed.
// It calls tell, if that is not nil, with how much is there and how much there
// will be, or -1.
func (r *Release) Download(ctx context.Context, name string, tell func(done, size int64)) ([]byte, error) {
	want, ok := r.sums[name]
	if !ok {
		return nil, fmt.Errorf("release %s has no file %s", r.Version, name)
	}
	var b bytes.Buffer
	if err := get(ctx, base+"/download/v"+r.Version+"/"+name, maxFile, &b, tell); err != nil {
		return nil, fmt.Errorf("downloading %s: %w", name, err)
	}
	if sum := sha256.Sum256(b.Bytes()); hex.EncodeToString(sum[:]) != want {
		return nil, fmt.Errorf("%s is not the file that was signed, so it was thrown away", name)
	}
	return b.Bytes(), nil
}

// signature is what ssh-keygen -Y sign writes, and signed is what the key
// signs. See PROTOCOL.sshsig of OpenSSH.
type signature struct {
	Magic     [6]byte
	Version   uint32
	Key       []byte
	Purpose   string
	Reserved  string
	Hash      string
	Signature []byte
}

type signed struct {
	Magic    [6]byte
	Purpose  string
	Reserved string
	Hash     string
	Sum      []byte
}

var magic = [6]byte([]byte("SSHSIG"))

// Verify says whether sig is a signature of list by one of the release keys in
// signers, as 'ssh-keygen -Y verify' does.
func Verify(signers, list, sig []byte) error {
	block, _ := pem.Decode(sig)
	if block == nil || block.Type != "SSH SIGNATURE" {
		return errors.New("the signature cannot be read")
	}
	var s signature
	if err := ssh.Unmarshal(block.Bytes, &s); err != nil || s.Magic != magic || s.Version != 1 {
		return errors.New("the signature cannot be read")
	}
	if s.Purpose != purpose {
		return fmt.Errorf("the signature is for something else, %q", s.Purpose)
	}
	var sum []byte
	switch s.Hash {
	case "sha512":
		h := sha512.Sum512(list)
		sum = h[:]
	case "sha256":
		h := sha256.Sum256(list)
		sum = h[:]
	default:
		return fmt.Errorf("the signature uses %q", s.Hash)
	}
	key, err := known(signers, s.Key)
	if err != nil {
		return err
	}
	var by ssh.Signature
	if err := ssh.Unmarshal(s.Signature, &by); err != nil {
		return errors.New("the signature cannot be read")
	}
	return key.Verify(ssh.Marshal(signed{magic, s.Purpose, s.Reserved, s.Hash, sum}), &by)
}

// known returns the key, if it is one of those in signers. ssh-keygen allows
// more in such a file, such as a date until which a key counts. What this does
// not understand it refuses, so that it never accepts a key that ssh-keygen
// would not.
func known(signers, key []byte) (ssh.PublicKey, error) {
	var found ssh.PublicKey
	for line := range strings.Lines(string(signers)) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "release@knock-knock" || f[1] != `namespaces="`+purpose+`"` {
			return nil, fmt.Errorf("the list of release keys has a line that is none: %q", line)
		}
		b, err := base64.StdEncoding.DecodeString(f[3])
		if err != nil {
			return nil, fmt.Errorf("the list of release keys: %w", err)
		}
		k, err := ssh.ParsePublicKey(b)
		if err != nil || k.Type() != f[2] {
			return nil, fmt.Errorf("the list of release keys has a key that is none: %q (%v)", line, err)
		}
		if bytes.Equal(b, key) {
			found = k
		}
	}
	if found != nil {
		return found, nil
	}
	sum := sha256.Sum256(key)
	return nil, fmt.Errorf("it is by the key SHA256:%s", base64.RawStdEncoding.EncodeToString(sum[:]))
}

// get downloads a file, and goes on where it was if the connection breaks.
func get(ctx context.Context, url string, most int64, to *bytes.Buffer, tell func(done, size int64)) error {
	for n := 1; ; n++ {
		again, err := part(ctx, url, most, to, tell)
		if err == nil || !again || n == attempts || ctx.Err() != nil {
			return err
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(n) * pause):
		}
	}
}

var pause = time.Second

var errStill = errors.New("nothing came for a while")

// part gets what is missing of a file, and says whether it makes sense to ask
// again.
func part(ctx context.Context, url string, most int64, to *bytes.Buffer, tell func(done, size int64)) (again bool, err error) {
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	still := time.AfterFunc(patience, func() { stop(errStill) })
	defer still.Stop()
	defer func() {
		if err != nil && context.Cause(ctx) == errStill {
			err = errStill
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	// It says nothing about this computer, not even which version asks.
	req.Header.Set("User-Agent", "knk")
	if to.Len() > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", to.Len()))
	}
	res, err := http.DefaultClient.Do(req)
	if unknown := (x509.UnknownAuthorityError{}); errors.As(err, &unknown) {
		if runtime.GOOS == "linux" { // a small system may come without the list
			err = fmt.Errorf("%w (if this computer has no list of certificate authorities, install the package ca-certificates)", err)
		}
		return false, err
	}
	if err != nil {
		return true, err
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusOK:
		to.Reset() // all of it, from the start
	case res.StatusCode == http.StatusPartialContent && to.Len() > 0:
	default:
		return res.StatusCode >= 500, fmt.Errorf("the answer was %s", res.Status)
	}
	size := int64(-1)
	if res.ContentLength >= 0 {
		size = int64(to.Len()) + res.ContentLength
	}
	for b := make([]byte, 64<<10); ; {
		n, err := res.Body.Read(b)
		still.Reset(patience)
		to.Write(b[:n])
		if int64(to.Len()) > most {
			return false, errors.New("it is larger than it can be")
		}
		if tell != nil && n > 0 {
			tell(int64(to.Len()), size)
		}
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return true, err
		}
	}
}
