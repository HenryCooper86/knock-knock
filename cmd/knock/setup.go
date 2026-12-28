package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"knock-knock/internal/link"
	"knock-knock/internal/netif"
	"knock-knock/internal/node"
	"knock-knock/internal/oidc"
	"knock-knock/internal/stream"
	"knock-knock/internal/trust"
)

// What follows lets the dashboard do what used to need a terminal: start a
// network, take one over, change its servers, lock the admin key and connect
// this computer. A secret that is typed for these goes into a window of the
// operating system and from there to this program. It is never sent to the
// page, and the page never sends one.

// errLocked means that the admin key needs its passphrase and nobody gave it.
var errLocked = errors.New("the admin key on this computer is locked")

// askPhrase asks for the admin key's passphrase in a window. After someone
// closes it, nothing asks again until they press Unlock: the page looks for
// news every few seconds, and a window for each time would be a nuisance.
func (d *dash) askPhrase(prompt string) (string, error) {
	if d.held.Load() {
		return "", errLocked
	}
	text := strings.TrimSuffix(strings.TrimSpace(prompt), ":") + "."
	phrase, err := askWindow(d.ctx, text, "Unlock", true)
	switch {
	case errors.Is(err, errNoWindow) && d.terminal != nil:
		return d.terminal(prompt)
	case err != nil:
		d.held.Store(true)
		return "", errLocked
	}
	return phrase, nil
}

// unlock is what the Unlock button does: ask again.
func (d *dash) unlock(ctx context.Context, _ *session, _ []byte) (any, error) {
	d.held.Store(false)
	s, err := open(ctx)
	if err != nil && !notYet(err) {
		return nil, err
	}
	if s != nil {
		s.client.Close()
	}
	return struct{}{}, nil
}

func (d *dash) quit(context.Context, *session, []byte) (any, error) {
	if d.stop == nil {
		return nil, errors.New("this dashboard cannot be stopped from the page")
	}
	// After the answer is on its way.
	time.AfterFunc(300*time.Millisecond, d.stop)
	return struct{}{}, nil
}

func startNetwork(ctx context.Context, _ *session, body []byte) (any, error) {
	in, err := read[struct{ Name, Range string }](body)
	if err != nil {
		return nil, err
	}
	if in.Range == "" {
		in.Range = defaultRange
	}
	if !trust.ValidName(in.Name) {
		return nil, errors.New("network names use a-z, 0-9 and hyphens, up to 63 characters")
	}
	raw, err := askWindow(ctx, "Paste the claim link that knock-server printed when it first started.\n\nIt is a secret until it has been used, which is why this window asks for it and the page does not.", "Create the network", true)
	if err != nil {
		return nil, instead(err, "knock create - --name "+in.Name)
	}
	return createNetwork(ctx, strings.TrimSpace(raw), in.Name, in.Range, true)
}

func takeOver(ctx context.Context, _ *session, body []byte) (any, error) {
	if _, err := read[struct{}](body); err != nil {
		return nil, err
	}
	raw, err := askWindow(ctx, "Paste the long line from the end of your recovery kit.\n\nIt is a key to the whole network, which is why this window asks for it and the page does not.", "Take over", true)
	if err != nil {
		return nil, instead(err, "knock recover -")
	}
	s, err := recoverNetwork(ctx, strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	defer s.client.Close()
	return struct {
		Network string   `json:"network"`
		Me      string   `json:"me"`
		Others  []string `json:"others"`
	}{s.log.Name(), s.me().Name, append([]string{}, s.otherOwners()...)}, nil
}

func becomeAdmin(_ context.Context, _ *session, body []byte) (any, error) {
	in, err := read[struct{ Link string }](body)
	if err != nil {
		return nil, err
	}
	// People paste the whole command they were sent.
	words := strings.Fields(in.Link)
	if len(words) == 0 {
		return nil, errors.New("paste the join link that an owner of the network gave you")
	}
	key, file, err := newAdmin(words[len(words)-1])
	if err != nil {
		return nil, err
	}
	return struct {
		Key  string `json:"key"`
		File string `json:"file"`
	}{key.String(), file}, nil
}

// forgetKey puts aside an admin key that the network never came to know, so
// that this computer can start over. The file is kept under another name.
func forgetKey(ctx context.Context, _ *session, body []byte) (any, error) {
	if _, err := read[struct{}](body); err != nil {
		return nil, err
	}
	s, err := open(ctx)
	if err == nil {
		s.client.Close()
		return nil, errors.New("this computer's admin key is in use by a network, so it stays")
	}
	if !errors.As(err, new(notAdded)) && !errors.Is(err, errUnfinished) && !errors.As(err, new(unreachable)) {
		return nil, err
	}
	dir, err := adminDir()
	if err != nil {
		return nil, err
	}
	unlock, err := dir.Lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	from := filepath.Join(string(dir), adminFile)
	return struct{}{}, os.Rename(from, fmt.Sprintf("%s.unused-%d", from, time.Now().Unix()))
}

func addServerHere(ctx context.Context, s *session, body []byte) (any, error) {
	if _, err := read[struct{}](body); err != nil {
		return nil, err
	}
	raw, err := askWindow(ctx, "Paste the claim link that the new knock-server printed when it first started.", "Add the server", true)
	if err != nil {
		return nil, instead(err, "knock server add -")
	}
	l, err := link.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	if l.Kind != link.Claim {
		return nil, errors.New("this is not a claim link; a new server prints one when it first starts")
	}
	if err := s.addServer(ctx, l); err != nil {
		return nil, err
	}
	return struct {
		Addr string `json:"addr"`
	}{l.Servers[0].Addr}, nil
}

func removeServerHere(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ Addr string }](body)
	if err != nil {
		return nil, err
	}
	return struct{}{}, s.removeServer(ctx, in.Addr)
}

func setSignIn(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		Issuer       string
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}](body)
	if err != nil {
		return nil, err
	}
	c := trust.SignIn{Issuer: strings.TrimSpace(in.Issuer), ClientID: strings.TrimSpace(in.ClientID), ClientSecret: strings.TrimSpace(in.ClientSecret)}
	if c.Issuer == "" {
		c = trust.SignIn{}
	} else {
		if c.ClientID == "" {
			return nil, errors.New("the provider gives you a client ID when you register knock with it; it is needed here")
		}
		if err := oidc.Check(ctx, c.Issuer); err != nil {
			return nil, err
		}
	}
	return struct{}{}, s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignSignIn(s.key, c) })
}

// lockHere gives this computer's admin key a passphrase, or takes it off.
func lockHere(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ Lock bool }](body)
	if err != nil {
		return nil, err
	}
	ask := func(prompt string) (string, error) {
		return askWindow(ctx, strings.TrimSuffix(strings.TrimSpace(prompt), ":")+".", "Continue", true)
	}
	if !in.Lock {
		// The key is open in this program, so nothing has asked for the
		// passphrase in a while. Taking it off is worth asking once more.
		if s.Sealed == nil {
			return nil, errors.New("the admin key has no passphrase")
		}
		phrase, err := ask("To take the passphrase off, type it once more")
		if err != nil {
			return nil, instead(err, "knock admin unlock")
		}
		if _, err := s.Sealed.open(phrase, s.Network); err != nil {
			return nil, err
		}
	}
	return struct{}{}, instead(lockKey(s.dir, in.Lock, ask), "knock admin lock")
}

// asRoot runs this program as the administrator. The operating system asks
// for the password in a window of its own, and says why. Tests replace it.
var asRoot = func(ctx context.Context, why string, args ...string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		out, err := exec.CommandContext(ctx, self, args...).CombinedOutput()
		return said(err, out)
	}
	if runtime.GOOS == "darwin" {
		cmd := exec.CommandContext(ctx, "/usr/bin/osascript", append([]string{"-", why, self}, args...)...)
		cmd.Stdin = strings.NewReader(appleRoot)
		var msg bytes.Buffer
		cmd.Stderr = &msg
		if err := cmd.Run(); err != nil {
			text := msg.String()
			if strings.Contains(text, "-128") {
				return errDeclined
			}
			return said(err, []byte(appleSaid.ReplaceAllString(strings.TrimSpace(text), "$1")))
		}
		return nil
	}
	const cannot = "this computer cannot ask for the administrator's password in a window. In a terminal, run: "
	path, err := exec.LookPath("pkexec")
	if err != nil {
		return errors.New(cannot + byHand(args))
	}
	out, err := exec.CommandContext(ctx, path, append([]string{self}, args...)...).CombinedOutput()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit) && exit.ExitCode() == 126:
		return errDeclined // the window was closed, or the password was wrong
	case errors.As(err, &exit) && exit.ExitCode() == 127 && !bytes.Contains(out, []byte("knock:")):
		// pkexec itself could not go on: mostly nothing is running that
		// could show its window.
		return errors.New(cannot + byHand(args))
	}
	return said(err, out)
}

// byHand is the command that does in a terminal what args would have done
// here. The files the page made for it are gone by then, so a link is pasted
// into 'knock join' instead of being read from one.
func byHand(args []string) string {
	var keep, join []string
	if len(args) > 2 && args[0] == "logs" {
		// A key is typed where the command asks for it, and the address of
		// an endpoint was in a file too.
		for _, a := range args {
			switch {
			case a == "--page":
			case strings.HasPrefix(a, "--key-file="):
				if args[2] == "http" {
					keep = append(keep, "--auth")
				}
			case strings.HasPrefix(a, "--sign-file="):
				keep = append(keep, "--sign")
			case strings.HasPrefix(a, "--url-file="):
				keep = append(keep, "--url", "'the address'")
			case strings.ContainsAny(a, " &;|<>()$`\\\"'*?#~!"):
				keep = append(keep, "'"+strings.ReplaceAll(a, "'", `'\''`)+"'")
			default:
				keep = append(keep, a)
			}
		}
		return "sudo knock " + strings.Join(keep, " ")
	}
	linked := false
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--join-file":
			linked = true
			i++
		case a == "--progress":
			i++
		case (a == "--name" || a == "--operator") && i+1 < len(args):
			join = append(join, a, args[i+1])
			i++
		default:
			keep = append(keep, a)
		}
	}
	cmd := "sudo knock " + strings.Join(keep, " ")
	if linked {
		return "sudo knock " + strings.Join(append([]string{"join", "-"}, join...), " ") + " (and paste the link), then: " + cmd
	}
	return cmd
}

// The words of the command are quoted one by one, so that none of them can
// be read as more than one, or as something else to run.
const appleRoot = `on run argv
	set cmd to ""
	repeat with i from 2 to (count of argv)
		set cmd to cmd & quoted form of (item i of argv) & " "
	end repeat
	do shell script cmd with prompt (item 1 of argv) with administrator privileges
end run
`

var appleSaid = regexp.MustCompile(`(?s)^.*?execution error: (.*?)(?: \(-?\d+\))?$`)

// said turns what a failed command printed into the error.
func said(err error, out []byte) error {
	if err == nil {
		return nil
	}
	text := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(out)), "knock:"))
	if text == "" {
		return err
	}
	return errors.New(text)
}

// connecting is a try to connect this computer that waits for the
// administrator's password, or for an admin's approval.
type connecting struct {
	Busy    bool   `json:"busy"`
	Code    string `json:"code,omitempty"`    // shown on this device; an admin has to enter it
	Problem string `json:"problem,omitempty"` // why the last try failed
	note    string
}

// webHere is this computer as a device of the network.
type webHere struct {
	System  string `json:"system"`
	Name    string `json:"name"` // what it would be called
	Running bool   `json:"running"`
	// Joined says that this computer has device keys. Only the
	// administrator can read them, so this is all the page learns.
	Joined  bool         `json:"joined"`
	Service bool         `json:"service"` // knock starts with the computer
	Options upOptions    `json:"options"`
	Forward bool         `json:"forward"` // this system can be a router or an exit
	Problem string       `json:"problem,omitempty"`
	Status  *node.Status `json:"status,omitempty"`
	Finds   []webFinding `json:"findings"`
	Trying  connecting   `json:"trying"`
	// Sites are the Datadog sites that events can be sent to.
	Sites []string `json:"sites"`
}

type webFinding struct {
	OK   bool   `json:"ok"`
	Text string `json:"text"`
	Do   string `json:"do,omitempty"`
}

// statusSocket is where a running knock answers. Tests move it.
var statusSocket = socketPath

func (d *dash) here(_ context.Context, _ *session, body []byte) (any, error) {
	in, err := read[struct{ Device string }](body)
	if err != nil {
		return nil, err
	}
	out := webHere{System: runtime.GOOS, Name: defaultName(), Forward: netif.CanForward, Finds: []webFinding{}, Sites: stream.DatadogSites}
	out.Options, out.Service = theHost().installed()
	if _, err := os.Stat(string(stateDir())); err == nil {
		out.Joined = true
	}
	if st, err := node.ReadStatus(statusSocket); err == nil {
		out.Running, out.Joined, out.Status = true, true, &st
		if st.Peers == nil {
			st.Peers = []node.PeerStatus{}
		}
		for _, f := range diagnose(st, in.Device, time.Now()) {
			out.Finds = append(out.Finds, webFinding{f.OK, f.Text, f.Do})
		}
	} else if out.Service {
		out.Problem = "knock is set to run on this computer, but it does not answer. " + strings.TrimPrefix(err.Error(), "knock is not running (start it with 'sudo knock up'): ")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.trying.Busy && d.trying.note != "" {
		var p progress
		if raw, err := os.ReadFile(d.trying.note); err == nil && json.Unmarshal(raw, &p) == nil {
			d.trying.Code = p.Code
		}
	}
	out.Trying = d.trying
	return out, nil
}

// elevate runs 'knock service' as the administrator, in the background: the
// password window, and an approval, can take as long as a person does.
// What is in scratch, a directory, is deleted when it is over.
func (d *dash) elevate(why, scratch string, args ...string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.trying.Busy {
		return errors.New("knock is already waiting for the administrator's password; the window may be behind this one")
	}
	d.trying = connecting{Busy: true}
	if scratch != "" {
		d.trying.note = filepath.Join(scratch, progressFile)
	}
	ctx := d.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	d.work.Add(1)
	go func() {
		defer d.work.Done()
		err := asRoot(ctx, why, args...)
		d.mu.Lock()
		defer d.mu.Unlock()
		d.trying = connecting{}
		if err != nil && !errors.Is(err, errDeclined) {
			d.trying.Problem = err.Error()
		}
		if scratch != "" {
			os.RemoveAll(scratch)
		}
	}()
	return nil
}

const progressFile = "progress"

func (o upOptions) flags() []string { return o.args()[1:] }

// connectHere makes this computer a device of the network and keeps knock
// running on it. An admin's computer lets itself in; any other needs a link.
func (d *dash) connectHere(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		Name    string
		Groups  []string
		Options upOptions
	}](body)
	if err != nil {
		return nil, err
	}
	if !trust.ValidName(in.Name) {
		return nil, errors.New("device names use a-z, 0-9 and hyphens, up to 63 characters")
	}
	if err := in.Options.check(); err != nil {
		return nil, err
	}
	var l string
	if s != nil {
		// Good for one device and a few minutes, and used at once.
		inv, _, err := s.invite(ctx, 1, 10*time.Minute, time.Time{}, in.Groups)
		if err != nil {
			return nil, err
		}
		l = inv.String()
	} else {
		raw, err := askWindow(ctx, "Paste the link that the network's admin gave you.\n\nAn invite link is a secret until it has been used, which is why this window asks for it and the page does not.", "Connect this computer", true)
		if err != nil {
			return nil, instead(err, "sudo knock join -")
		}
		words := strings.Fields(raw)
		l = words[len(words)-1]
		if p, err := link.Parse(l); err != nil {
			return nil, err
		} else if p.Kind != link.Invite && p.Kind != link.Join {
			return nil, errors.New("this is not a link that adds a device")
		}
	}
	scratch, err := os.MkdirTemp("", "knock-connect-")
	if err != nil {
		return nil, err
	}
	file := filepath.Join(scratch, "link")
	if err := os.WriteFile(file, []byte(l), 0o600); err != nil {
		os.RemoveAll(scratch)
		return nil, err
	}
	args := append([]string{"service", "install", "--join-file", file, "--name", in.Name, "--operator", strconv.Itoa(os.Getuid()), "--progress", filepath.Join(scratch, progressFile)}, in.Options.flags()...)
	if err := d.elevate("knock wants to connect this computer to the network and keep it connected.", scratch, args...); err != nil {
		os.RemoveAll(scratch)
		return nil, err
	}
	return struct{}{}, nil
}

// runHere changes how knock runs on this computer, or stops it.
func (d *dash) runHere(_ context.Context, _ *session, body []byte) (any, error) {
	in, err := read[struct {
		Run     bool
		Options upOptions
	}](body)
	if err != nil {
		return nil, err
	}
	if !in.Run {
		return struct{}{}, d.elevate("knock wants to disconnect this computer from the network. It stays a member, and can be connected again.", "", "service", "remove")
	}
	if err := in.Options.check(); err != nil {
		return nil, err
	}
	return struct{}{}, d.elevate("knock wants to change how this computer is connected to the network.", "", append([]string{"service", "install"}, in.Options.flags()...)...)
}
