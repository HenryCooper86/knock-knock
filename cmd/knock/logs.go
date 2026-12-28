package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"knock-knock/internal/node"
	"knock-knock/internal/stream"
)

const logsUsage = `use:
  sudo knock logs add datadog [--site datadoghq.eu]
  sudo knock logs add elastic --url https://es.example:9200 [--index logs-knock-default]
  sudo knock logs add wazuh --url udp://wazuh.example:514
  sudo knock logs add http --url https://example.com/events [--auth] [--sign]
  sudo knock logs add syslog --url tls://logs.example:6514
  sudo knock logs add file --url /var/log/knock-events.json
       with any of them: [--name N] [--send changes,refused,alarms,devices] [--history] [--plain]
  knock logs                 list where this device sends events and how that goes
  sudo knock logs test <name>
  sudo knock logs remove <name>`

// isRoot says whether this program runs as the administrator. Tests replace it.
var isRoot = func() bool { return os.Geteuid() == 0 }

// kindsOf turns "changes,alarms" into the kinds of event they mean.
func kindsOf(words string) ([]string, error) {
	var out []string
	for _, w := range strings.Split(words, ",") {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" || w == "all" {
			continue
		}
		i := slices.IndexFunc(stream.Kinds, func(k struct{ Kind, Word, About string }) bool { return k.Word == w || k.Kind == w })
		if i < 0 {
			var all []string
			for _, k := range stream.Kinds {
				all = append(all, k.Word)
			}
			return nil, fmt.Errorf("%q is not something to send; choose from %s", w, strings.Join(all, ", "))
		}
		if !slices.Contains(out, stream.Kinds[i].Kind) {
			out = append(out, stream.Kinds[i].Kind)
		}
	}
	if len(out) == len(stream.Kinds) {
		return nil, nil
	}
	return out, nil
}

func wordsOf(kinds []string) string {
	if len(kinds) == 0 {
		return "everything"
	}
	var out []string
	for _, k := range stream.Kinds {
		if slices.Contains(kinds, k.Kind) {
			out = append(out, k.Word)
		}
	}
	return strings.Join(out, ", ")
}

// secretFrom reads a key from a file, and deletes the file: it is how the
// dashboard hands one over without it showing in the list of processes.
//
// This runs as the administrator and the file comes from a user, so it reads
// only an ordinary, short file and follows no link put in its place. From
// the dashboard it also refuses a file that belongs to the administrator: a
// user's file never does, and such a file is not the user's to send anywhere.
func secretFrom(file string, page bool) (string, error) {
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", fmt.Errorf("the file with the key cannot be read: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || fi.Size() > 8<<10 || (st != nil && st.Nlink > 1) || (page && isRoot() && st != nil && st.Uid == 0) {
		return "", errors.New("the file with the key is not a file that knock made for it")
	}
	b, err := io.ReadAll(io.LimitReader(f, 8<<10))
	os.Remove(file)
	if err != nil {
		return "", err
	}
	if s := strings.TrimSpace(string(b)); s != "" {
		return s, nil
	}
	return "", errors.New("the key is empty")
}

// thisDevice names the network and the device that events are sent for.
func thisDevice() (network, name string, changes int, err error) {
	id, err := stateDir().LoadIdentity()
	if err != nil {
		return "", "", 0, errors.New("this computer has not joined a network yet, so it has nothing to send")
	}
	l, err := stateDir().LoadLog(id.Network)
	if err != nil {
		return "", "", 0, errors.New("this computer started to join a network and never finished; join again first")
	}
	return l.Name(), id.Name, l.Len(), nil
}

func logsCommand(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	var d stream.Dest
	fs.StringVar(&d.Name, "name", "", "what to call this destination; the kind, if nothing is given")
	fs.StringVar(&d.URL, "url", "", "the `address`, or the path of a file")
	fs.StringVar(&d.Site, "site", "", "the Datadog `site`, such as datadoghq.eu")
	fs.StringVar(&d.Index, "index", "", "the Elasticsearch index or data stream")
	fs.BoolVar(&d.History, "history", false, "also send every change made so far")
	fs.BoolVar(&d.Plain, "plain", false, "allow sending without encryption over the internet")
	send := fs.String("send", "", "what to send: changes,refused,alarms,devices; everything if nothing is given")
	auth := fs.Bool("auth", false, "http: ask for a token to send in the Authorization header")
	sign := fs.Bool("sign", false, "http: ask for a secret to sign each request with")
	urlFile := fs.String("url-file", "", "read the address from this `file`, and delete the file")
	keyFile := fs.String("key-file", "", "read the key from this `file`, and delete the file")
	signFile := fs.String("sign-file", "", "read the signing secret from this `file`, and delete the file")
	noTest := fs.Bool("no-test", false, "add it without sending a test event first")
	page := fs.Bool("page", false, "the dashboard asks, so say nothing about commands")
	asJSON := fs.Bool("json", false, "list as JSON")
	return func(args []string) error {
		if len(args) == 0 || args[0] == "list" {
			return listLogs(*asJSON)
		}
		if len(args) != 2 || !slices.Contains([]string{"add", "test", "remove"}, args[0]) {
			return errors.New(logsUsage)
		}
		if !isRoot() {
			return fmt.Errorf("this device's settings belong to the administrator; run it as 'sudo knock logs %s'", strings.Join(args, " "))
		}
		dir := string(stateDir())
		network, device, changes, err := thisDevice()
		if err != nil {
			return err
		}
		unlock, err := stateDir().Lock()
		if err != nil {
			return fmt.Errorf("another knock command is changing this device's settings; try again in a moment (%w)", err)
		}
		defer unlock()
		c, err := stream.Load(dir)
		if err != nil {
			return err
		}
		at := func(name string) int {
			return slices.IndexFunc(c.Streams, func(x stream.Dest) bool { return x.Name == name })
		}
		switch args[0] {
		case "remove":
			i := at(args[1])
			if i < 0 {
				return fmt.Errorf("there is no destination named %q; see them with 'knock logs'", args[1])
			}
			c.Streams = slices.Delete(c.Streams, i, i+1)
			if err := c.Save(dir); err != nil {
				return err
			}
			fmt.Printf("This device no longer sends events to %s.\n", args[1])
			return nil
		case "test":
			i := at(args[1])
			if i < 0 {
				return fmt.Errorf("there is no destination named %q; see them with 'knock logs'", args[1])
			}
			if err := stream.Send(ctx, c.Streams[i], []stream.Event{stream.TestEvent(network, device)}); err != nil {
				return err
			}
			if !c.Streams[i].Confirms() {
				fmt.Printf("A test event was sent to %s. Over UDP nothing says whether it arrived: look there for \"A test from %s\".\n", c.Streams[i].To(), device)
				return nil
			}
			fmt.Printf("%s took a test event. Look there for \"A test from %s\".\n", c.Streams[i].To(), device)
			return nil
		}

		d.Kind = args[1]
		if d.Name == "" {
			d.Name = d.Kind
		}
		if d.Send, err = kindsOf(*send); err != nil {
			return err
		}
		if at(d.Name) >= 0 {
			return fmt.Errorf("there is a destination named %q already; give this one another with --name, or remove that one first", d.Name)
		}
		// A key is never an argument, where every user of this computer
		// could read it. It is typed here, or comes in a file.
		ask := func(file, prompt string) (string, error) {
			if file != "" {
				return secretFrom(file, *page)
			}
			s, err := askPassphrase(prompt)
			if s = strings.TrimSpace(s); s == "" {
				return "", errors.Join(errors.New("no key was given"), err)
			}
			return s, nil
		}
		if *urlFile != "" {
			// An address can hold a token, and then it is no argument either.
			if d.URL, err = secretFrom(*urlFile, *page); err != nil {
				return err
			}
		}
		switch d.Kind {
		case "datadog":
			d.Secret, err = ask(*keyFile, "Datadog API key (it is not shown): ")
		case "elastic":
			d.Secret, err = ask(*keyFile, "Elasticsearch API key in its encoded form, or user:password (it is not shown): ")
		case "http":
			if *auth || *keyFile != "" {
				d.Secret, err = ask(*keyFile, "Token for the Authorization header (it is not shown): ")
			}
			if err == nil && (*sign || *signFile != "") {
				d.Sign, err = ask(*signFile, "Secret to sign requests with (it is not shown): ")
			}
		}
		if err != nil {
			return err
		}
		if err := d.Check(); err != nil {
			return err
		}
		d.Made = time.Now().UTC().Truncate(time.Second)
		if !d.History {
			d.Start = &changes // what happens from this moment on, not from when knock next looks
		}
		if !*noTest {
			if err := stream.Send(ctx, d, []stream.Event{stream.TestEvent(network, device)}); err != nil {
				if *page {
					return fmt.Errorf("the test event did not arrive, so nothing was added: %w", err)
				}
				return fmt.Errorf("%w\nThe test event did not arrive, so nothing was added. To add it all the same, say --no-test", err)
			}
		}
		c.Streams = append(c.Streams, d)
		if err := c.Save(dir); err != nil {
			return err
		}
		from := "what happens from now on"
		if d.History {
			from = "every change so far, and what happens from now on"
		}
		fmt.Printf("This device now sends %s to %s: %s.\n", wordsOf(d.Send), d.To(), from)
		switch {
		case *noTest:
		case !d.Confirms():
			fmt.Printf("A test event was sent. Over UDP nothing says whether it arrived: look there for \"A test from %s\".\n", device)
		default:
			fmt.Printf("A test event arrived there. Look for \"A test from %s\".\n", device)
		}
		if _, err := node.ReadStatus(statusSocket); err != nil {
			fmt.Println("knock is not running on this device, so nothing is sent yet. It starts with 'sudo knock up' or 'sudo knock service install'.")
		}
		return nil
	}
}

// listLogs shows the destinations. A running device says how each is doing;
// without one, the file says what they are.
func listLogs(asJSON bool) error {
	var streams []stream.Status
	running := true
	s, err := node.ReadStatus(statusSocket)
	if err == nil {
		streams = s.Streams
	} else {
		running = false
		c, lerr := stream.Load(string(stateDir()))
		if lerr != nil {
			if errors.Is(lerr, os.ErrPermission) {
				return errors.New("knock is not running on this device, and its settings belong to the administrator; run 'sudo knock logs'")
			}
			return lerr
		}
		for _, d := range c.Streams {
			streams = append(streams, stream.Status{Name: d.Name, Kind: d.Kind, To: d.To(), Send: d.Send})
		}
	}
	if asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		return e.Encode(struct {
			Running bool            `json:"running"`
			Problem string          `json:"problem,omitempty"`
			Streams []stream.Status `json:"streams"`
		}{running, s.StreamProblem, append([]stream.Status{}, streams...)})
	}
	if s.StreamProblem != "" {
		fmt.Printf("Nothing is sent, because the settings cannot be used: %s\n\n", s.StreamProblem)
	}
	if len(streams) == 0 {
		fmt.Println("This device sends its events nowhere. Add a destination with 'sudo knock logs add'; 'knock help' lists them.")
		return nil
	}
	printStreams(streams, running)
	if !running {
		fmt.Println("\nknock is not running on this device, so nothing is sent now.")
	}
	return nil
}

func printStreams(streams []stream.Status, running bool) {
	w := table()
	fmt.Fprintln(w, "NAME\tTO\tSENDS\tSTATE")
	for _, x := range streams {
		state := "-"
		switch {
		case !running:
		case x.Error != "":
			state = "failing"
			if !x.Since.IsZero() {
				state += " for " + time.Since(x.Since).Round(time.Second).String()
			}
			state += ": " + x.Error
		case x.LastOK.IsZero():
			state = "nothing to send yet"
		default:
			state = fmt.Sprintf("%d sent, the last %s ago", x.Sent, time.Since(x.LastOK).Round(time.Second))
		}
		if x.Waiting > 0 {
			state += fmt.Sprintf("; %d waiting", x.Waiting)
		}
		if x.Dropped > 0 {
			state += fmt.Sprintf("; %d lost while it did not answer", x.Dropped)
		}
		if x.Skipped > 0 {
			state += fmt.Sprintf("; %d skipped because it refuses them (%s)", x.Skipped, x.Refusal)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", x.Name, x.To, wordsOf(x.Send), state)
	}
	w.Flush()
}

// addLogsHere adds a destination from the dashboard. A key for it is asked
// for in a window of the system and handed on in a file that only this user
// can read, so it passes neither the page nor the list of processes. The
// change itself is made as the administrator, who owns this device's settings.
func (d *dash) addLogsHere(ctx context.Context, _ *session, body []byte) (any, error) {
	in, err := read[struct {
		Kind, Name, Site, URL, Index string
		Send                         []string
		History, Plain, Auth, Sign   bool
	}](body)
	if err != nil {
		return nil, err
	}
	// Until this returns, a file with a key in it may exist.
	d.work.Add(1)
	defer d.work.Done()
	dest := stream.Dest{Kind: in.Kind, Name: strings.TrimSpace(in.Name), Site: in.Site, URL: strings.TrimSpace(in.URL), Index: strings.TrimSpace(in.Index), Send: in.Send, History: in.History, Plain: in.Plain}
	if dest.Name == "" {
		dest.Name = dest.Kind
	}
	if len(dest.Send) == len(stream.Kinds) {
		dest.Send = nil
	}
	// Everything else is checked before anyone is asked for a key.
	probe := dest
	probe.Secret = "-"
	if err := probe.Check(); err != nil {
		return nil, err
	}
	args := []string{"logs", "add", dest.Kind, "--page", "--name=" + dest.Name}
	// The address of an endpoint may hold a token, so it goes the way a key
	// goes: in a file, not in an argument that every user here can read.
	address := dest.URL
	if dest.Kind == "http" {
		address = ""
	}
	for flag, v := range map[string]string{"--url=": address, "--site=": dest.Site, "--index=": dest.Index, "--send=": strings.Join(dest.Send, ",")} {
		if v != "" {
			args = append(args, flag+v)
		}
	}
	slices.Sort(args[3:])
	if dest.History {
		args = append(args, "--history")
	}
	if dest.Plain {
		args = append(args, "--plain")
	}
	var asks [][3]string // the flag, the file's name, what to ask
	switch {
	case dest.Kind == "datadog":
		asks = append(asks, [3]string{"--key-file=", "key", "Paste the Datadog API key.\n\nIt is a secret, which is why this window asks for it and the page does not. It is kept on this computer, where only the administrator can read it, and sent to Datadog and nowhere else."})
	case dest.Kind == "elastic":
		asks = append(asks, [3]string{"--key-file=", "key", "Paste the Elasticsearch API key in its encoded form, or type user:password.\n\nIt is a secret, which is why this window asks for it and the page does not. It is kept on this computer, where only the administrator can read it."})
	case dest.Kind == "http" && in.Auth:
		asks = append(asks, [3]string{"--key-file=", "key", "Paste the token that the endpoint wants in the Authorization header.\n\nIt is a secret, which is why this window asks for it and the page does not."})
	}
	if dest.Kind == "http" && in.Sign {
		asks = append(asks, [3]string{"--sign-file=", "sign", "Type the secret that this computer and the endpoint share. Each request is signed with it, so that the endpoint can tell that it comes from here."})
	}
	scratch := ""
	if len(asks) > 0 || dest.Kind == "http" {
		if scratch, err = os.MkdirTemp("", "knock-logs-"); err != nil {
			return nil, err
		}
	}
	if dest.Kind == "http" {
		file := filepath.Join(scratch, "url")
		if err := os.WriteFile(file, []byte(dest.URL), 0o600); err != nil {
			os.RemoveAll(scratch)
			return nil, err
		}
		args = append(args, "--url-file="+file)
	}
	for _, a := range asks {
		secret, err := askWindow(ctx, a[2], "Continue", true)
		if err == nil && strings.TrimSpace(secret) == "" {
			err = errors.New("nothing was typed, so nothing was added")
		}
		file := filepath.Join(scratch, a[1])
		if err == nil {
			err = os.WriteFile(file, []byte(strings.TrimSpace(secret)), 0o600)
		}
		if err != nil {
			os.RemoveAll(scratch)
			return nil, instead(err, "sudo knock logs add "+dest.Kind)
		}
		args = append(args, a[0]+file)
	}
	if err := d.elevate("knock wants to send this computer's events to "+dest.To()+".", scratch, args...); err != nil {
		if scratch != "" {
			os.RemoveAll(scratch)
		}
		return nil, err
	}
	return struct{}{}, nil
}

// removeLogsHere stops sending to a destination.
func (d *dash) removeLogsHere(_ context.Context, _ *session, body []byte) (any, error) {
	in, err := read[struct{ Name string }](body)
	if err != nil {
		return nil, err
	}
	if probe := (stream.Dest{Name: in.Name, Kind: "file", URL: "/x"}); probe.Check() != nil {
		return nil, errors.New("there is no such destination")
	}
	return struct{}{}, d.elevate("knock wants to stop sending this computer's events to "+in.Name+".", "", "logs", "remove", in.Name)
}
