// Command pocketid stands in for the people in test/e2e/pocketid.sh: the
// admin who sets up a Pocket ID, and a person in front of a browser. It talks
// to a real Pocket ID over its own web interface.
//
// A person signs in with a passkey, which needs a browser and a key. Here the
// person is signed in with a one-time code that the admin interface gives out
// instead; everything after that is what a browser does.
//
//	pocketid cert <dir> <name>                  a certificate authority and a certificate for name
//	pocketid ready <address>                    whether it answers
//	pocketid setup <address>                    users, a group and knock-knock as a client; prints its client ID
//	pocketid browse <address> <user> <url>      the user opens the sign-in page that knock printed
//	pocketid type <address> <user> <code>       the user types a device's code on another device
//
// The admin interface's key is read from POCKETID_KEY.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "pocketid:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch {
	case len(args) == 3 && args[0] == "cert":
		return cert(args[1], args[2])
	case len(args) == 2 && args[0] == "ready":
		_, err := open(args[1]).call("GET", "/.well-known/openid-configuration", false, nil, nil)
		return err
	case len(args) == 2 && args[0] == "setup":
		return setup(args[1])
	case len(args) == 4 && args[0] == "browse":
		return browse(args[1], args[2], args[3])
	case len(args) == 4 && args[0] == "type":
		return typeCode(args[1], args[2], args[3])
	case len(args) == 4 && args[0] == "codes":
		// codes <address> <client> on|off: the client's "Allow device code sign-in".
		_, err := open(args[1]).call("PATCH", "/api/admin/clients/"+args[2], true, map[string]any{"deviceCodeEnabled": args[3] == "on"}, nil)
		return err
	case len(args) == 3 && args[0] == "ask":
		return ask(args[1], args[2])
	}
	return errors.New("see the comment at the top of test/e2e/pocketid/main.go")
}

// cert writes ca.pem, cert.pem and key.pem: Pocket ID has to be reached over
// HTTPS under a name, as passkeys and knock both require.
func cert(dir, name string) error {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "knock-knock test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	for file, block := range map[string]*pem.Block{"ca.pem": {Type: "CERTIFICATE", Bytes: caDER}, "cert.pem": {Type: "CERTIFICATE", Bytes: der}, "key.pem": {Type: "PRIVATE KEY", Bytes: keyDER}} {
		// The key is for one test and is read by another user in the container.
		if err := os.WriteFile(filepath.Join(dir, file), pem.EncodeToMemory(block), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// site is a Pocket ID as one browser sees it.
type site struct {
	base string
	http *http.Client
}

func open(base string) *site {
	jar, _ := cookiejar.New(nil)
	return &site{base: strings.TrimSuffix(base, "/"), http: &http.Client{Jar: jar, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// call sends in as JSON, if any, and reads the answer into out. It returns
// where the answer leads, if it is a redirect.
func (s *site) call(method, path string, admin bool, in, out any) (string, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return "", err
		}
		body = bytes.NewReader(b)
	}
	to := path
	if strings.HasPrefix(path, "/") {
		to = s.base + path
	}
	req, err := http.NewRequest(method, to, body)
	if err != nil {
		return "", err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if admin {
		req.Header.Set("X-API-KEY", os.Getenv("POCKETID_KEY"))
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, bytes.TrimSpace(b))
	}
	if out != nil && len(b) > 0 && resp.StatusCode < 300 {
		if err := json.Unmarshal(b, out); err != nil {
			return "", fmt.Errorf("%s %s: %w in %q", method, path, err, b)
		}
	}
	return resp.Header.Get("Location"), nil
}

type created struct {
	ID string `json:"id"`
}

// setup makes what an admin of Pocket ID would: a group, sam who is in it and
// whose email address is verified, kit whose address is not, and knock-knock
// as a public client that takes no code typed on another device, which is
// how the guide says to add it.
func setup(base string) error {
	s := open(base)
	var group, sam, kit, client created
	if _, err := s.call("POST", "/api/admin/user-groups", true, map[string]any{"name": "night_shift", "friendlyName": "Night shift"}, &group); err != nil {
		return err
	}
	person := func(name string, verified bool, out *created) error {
		_, err := s.call("POST", "/api/admin/users", true, map[string]any{"username": name, "email": name + "@example.com", "firstName": name, "lastName": "Test",
			"displayName": name, "emailVerified": verified}, out)
		return err
	}
	if err := errors.Join(person("sam", true, &sam), person("kit", false, &kit)); err != nil {
		return err
	}
	if _, err := s.call("PUT", "/api/admin/users/"+sam.ID+"/user-groups", true, map[string]any{"userGroupIds": []string{group.ID}}, nil); err != nil {
		return err
	}
	// The address is the one the dashboard tells an admin to enter: any port
	// of this address is then accepted, as RFC 8252 asks of a provider.
	if _, err := s.call("POST", "/api/admin/clients", true, map[string]any{"name": "knock-knock", "callbackURLs": []string{"http://127.0.0.1/callback"},
		"isPublic": true, "pkceEnabled": true, "deviceCodeEnabled": false}, &client); err != nil {
		return err
	}
	fmt.Println(client.ID)
	return nil
}

// ask is what a program other than knock can do with a join link's client
// ID, whatever knock's own settings say: ask Pocket ID for a code to sign in
// by. It fails if Pocket ID gives none.
func ask(base, client string) error {
	resp, err := http.PostForm(base+"/api/oidc/device/authorize", url.Values{"client_id": {client}, "scope": {"openid email"}, "nonce": {"someone-elses-device"}})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var got struct {
		Code string `json:"user_code"`
	}
	if json.Unmarshal(b, &got); resp.StatusCode != http.StatusOK || got.Code == "" {
		return fmt.Errorf("no code: %s %s", resp.Status, b)
	}
	fmt.Println(got.Code)
	return nil
}

// signIn signs a user in without a passkey, by a one-time code from the admin
// interface.
func (s *site) signIn(user string) error {
	var list struct {
		Data []struct {
			ID       string `json:"id"`
			Username string `json:"username"`
		} `json:"data"`
	}
	if _, err := s.call("GET", "/api/admin/users?pagination[limit]=100", true, nil, &list); err != nil {
		return err
	}
	for _, u := range list.Data {
		if u.Username != user {
			continue
		}
		var once struct {
			Token string `json:"token"`
		}
		if _, err := s.call("POST", "/api/admin/users/"+u.ID+"/one-time-access-token", true, map[string]any{}, &once); err != nil {
			return err
		}
		_, err := s.call("POST", "/api/one-time-access-token", false, map[string]any{"token": once.Token}, nil)
		return err
	}
	return fmt.Errorf("Pocket ID has no user %q", user)
}

// browse is the user opening the page knock printed: sign in, agree, and be
// sent back to the port on this device where knock waits.
func browse(base, user, page string) error {
	s := open(base)
	if err := s.signIn(user); err != nil {
		return err
	}
	to, err := s.call("GET", page, false, nil, nil)
	if err != nil {
		return err
	}
	at, err := url.Parse(to)
	if err != nil {
		return err
	}
	id := at.Query().Get("interaction")
	if id == "" {
		return fmt.Errorf("the sign-in page led to %q, not to the questions Pocket ID asks", to)
	}
	for range 6 {
		var now struct {
			Step string `json:"currentStep"`
		}
		if _, err := s.call("GET", "/api/oidc/interactions/"+id, false, nil, &now); err != nil {
			return err
		}
		var done struct {
			Redirect string `json:"redirectUrl"`
		}
		if _, err := s.call("POST", "/api/oidc/interactions/"+id+"/complete", false, map[string]any{"step": now.Step}, &done); err != nil {
			return err
		}
		if done.Redirect == "" {
			continue
		}
		back, err := s.call("GET", done.Redirect, false, nil, nil)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(back, "http://127.0.0.1:") {
			return fmt.Errorf("Pocket ID sent the browser to %q, not back to this device", back)
		}
		// The answer goes to knock on this device, as a browser would take it.
		resp, err := http.Get(back)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "You are signed in") {
			return fmt.Errorf("knock answered %d %q", resp.StatusCode, b)
		}
		return nil
	}
	return errors.New("Pocket ID went on asking")
}

// typeCode is the user on another device: signed in there, they type the
// code that the new device shows.
func typeCode(base, user, code string) error {
	s := open(base)
	if err := s.signIn(user); err != nil {
		return err
	}
	_, err := s.call("POST", "/api/oidc/device/verify?code="+url.QueryEscape(code), false, map[string]any{}, nil)
	return err
}
