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
	"time"

	"github.com/HenryCooper86/knock-knock/internal/flow"
	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/stream"
)

const workflowsUsage = `use:
  knk workflows                                  list channels, workflows, and what they prepared
  sudo knk workflows channel add slack [--name N]
  sudo knk workflows channel add web [--name N] [--auth] [--sign]
  sudo knk workflows channel add email --server smtp://mail.example.com:587 --from knock@example.com --to you@example.com [--user U]
  sudo knk workflows channel test <name>
  sudo knk workflows channel remove <name>
  knk workflows show                             the workflows as JSON, to edit
  sudo knk workflows set --file workflows.json   replace the workflows with those in a file
  sudo knk workflows test <name>                 run one once, with a made-up event
  sudo knk workflows remove <name>`

// flowsFile is what 'workflows show' prints and 'workflows set' reads.
type flowsFile struct {
	Flows []flow.Flow `json:"flows"`
}

// readFlows reads the workflows a user wrote. This runs as the administrator
// and the file comes from a user, so it reads only an ordinary file of a
// sensible size. A file the dashboard made is deleted.
func readFlows(file string, page bool) ([]flow.Flow, error) {
	f, err := openSecret(file)
	if err != nil {
		return nil, fmt.Errorf("the file with the workflows cannot be read: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > 512<<10 || (page && foreign(f, fi, page)) {
		return nil, errors.New("the file with the workflows is not an ordinary file of up to 512 kB")
	}
	b, err := io.ReadAll(io.LimitReader(f, 512<<10))
	if page {
		removeSecret(f, file)
	}
	if err != nil {
		return nil, err
	}
	var in flowsFile
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("the file is not a list of workflows as 'knk workflows show' prints it: %w", err)
	}
	return in.Flows, nil
}

func workflowsCommand(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	var ch flow.Channel
	fs.StringVar(&ch.Name, "name", "", "what to call the channel; its kind, if nothing is given")
	server := fs.String("server", "", "email: the mail `server`, as smtp://host:587 or smtps://host:465")
	fs.StringVar(&ch.User, "user", "", "email: the `account` on the mail server; its password is asked for")
	fs.StringVar(&ch.From, "from", "", "email: the `address` the mail comes from")
	to := fs.String("to", "", "email: who to write to, `addresses` with commas between")
	fs.BoolVar(&ch.Plain, "plain", false, "allow sending without encryption over the internet")
	auth := fs.Bool("auth", false, "web: ask for a token to send in the Authorization header")
	sign := fs.Bool("sign", false, "web: ask for a secret to sign each request with")
	urlFile := fs.String("url-file", "", "read the address from this `file`, and delete the file")
	keyFile := fs.String("key-file", "", "read the password or token from this `file`, and delete the file")
	signFile := fs.String("sign-file", "", "read the signing secret from this `file`, and delete the file")
	file := fs.String("file", "", "set: the `file` with the workflows")
	noTest := fs.Bool("no-test", false, "add a channel without sending a test message first")
	page := fs.Bool("page", false, "the dashboard asks, so say nothing about commands")
	asJSON := fs.Bool("json", false, "list as JSON")
	return func(args []string) error {
		if len(args) == 0 || args[0] == "list" {
			return listWorkflows(*asJSON)
		}
		if args[0] == "show" && len(args) == 1 {
			return showWorkflows()
		}
		channel := args[0] == "channel"
		if channel {
			args = args[1:]
		}
		ok := len(args) == 2 && slices.Contains([]string{"test", "remove"}, args[0]) ||
			channel && len(args) == 2 && args[0] == "add" || !channel && len(args) == 1 && args[0] == "set" && *file != ""
		if !ok {
			return errors.New(workflowsUsage)
		}
		if !isRoot() {
			return errors.New("this device's settings belong to the administrator; run it with sudo, as 'knk help' shows")
		}
		dir := string(stateDir())
		network, device, _, err := thisDevice()
		if err != nil {
			return errors.New("this computer has not joined a network yet, so nothing happens here that a workflow could act on")
		}
		unlock, err := stateDir().Lock()
		if err != nil {
			return fmt.Errorf("another knk command is changing this device's settings; try again in a moment (%w)", err)
		}
		defer unlock()
		c, err := flow.Load(dir)
		if err != nil {
			return err
		}
		save := func() error {
			if err := c.Check(); err != nil {
				return err
			}
			return c.Save(dir)
		}
		notRunning := func() {
			if _, err := node.ReadStatus(statusSocket); err != nil && !*page {
				fmt.Println("knock is not running on this device, so no workflow runs yet. It starts with 'sudo knk up' or 'sudo knk service install'.")
			}
		}
		hello := flow.Message{Flow: "test", Text: "A test from " + device + ": this channel works, and nothing happened.", Event: stream.TestEvent(network, device)}

		switch {
		case channel && args[0] == "remove":
			if _, ok := c.Channel(args[1]); !ok {
				return fmt.Errorf("there is no channel named %q; see them with 'knk workflows'", args[1])
			}
			for _, f := range c.Flows {
				if slices.ContainsFunc(f.Do, func(s flow.Step) bool { return s.Kind == "tell" && s.Channel == args[1] }) {
					return fmt.Errorf("the workflow %s tells %s; change or remove that workflow first", f.Name, args[1])
				}
			}
			c.Channels = slices.DeleteFunc(c.Channels, func(x flow.Channel) bool { return x.Name == args[1] })
			if err := save(); err != nil {
				return err
			}
			fmt.Printf("The channel %s is gone.\n", args[1])
			return nil
		case channel && args[0] == "test":
			x, ok := c.Channel(args[1])
			if !ok {
				return fmt.Errorf("there is no channel named %q; see them with 'knk workflows'", args[1])
			}
			if err := x.Send(ctx, hello); err != nil {
				return err
			}
			fmt.Printf("A test message went to %s (%s).\n", x.Name, x.Where())
			return nil
		case channel: // add
			ch.Kind = args[1]
			if ch.Name == "" {
				ch.Name = ch.Kind
			}
			if _, ok := c.Channel(ch.Name); ok {
				return fmt.Errorf("there is a channel named %q already; give this one another with --name, or remove that one first", ch.Name)
			}
			// An address with a token in it and a password are never
			// arguments, where every user of this computer could read them.
			ask := func(file, what, prompt string) (string, error) {
				if file != "" {
					return readOnce(file, *page, what)
				}
				s, err := askPassphrase(prompt)
				if s = strings.TrimSpace(s); s == "" {
					return "", errors.Join(errors.New("nothing was given"), err)
				}
				return s, nil
			}
			switch ch.Kind {
			case "slack":
				ch.URL, err = ask(*urlFile, "address", "The incoming webhook's address (it is not shown): ")
			case "web":
				ch.URL, err = ask(*urlFile, "address", "The web address to POST to (it is not shown): ")
				if err == nil && (*auth || *keyFile != "") {
					ch.Secret, err = ask(*keyFile, "key", "Token for the Authorization header (it is not shown): ")
				}
				if err == nil && (*sign || *signFile != "") {
					ch.Sign, err = ask(*signFile, "key", "Secret to sign requests with (it is not shown): ")
				}
			case "email":
				ch.URL = *server
				for _, a := range strings.Split(*to, ",") {
					if a = strings.TrimSpace(a); a != "" {
						ch.To = append(ch.To, a)
					}
				}
				if ch.User != "" {
					ch.Secret, err = ask(*keyFile, "key", "Password of "+ch.User+" on the mail server (it is not shown): ")
				}
			default:
				return fmt.Errorf("%q is not a kind of channel; they are slack, web and email", ch.Kind)
			}
			if err != nil {
				return err
			}
			if err := ch.Check(); err != nil {
				return err
			}
			ch.Made = time.Now().UTC().Truncate(time.Second)
			if !*noTest {
				if err := ch.Send(ctx, hello); err != nil {
					if *page {
						return fmt.Errorf("the test message did not arrive, so nothing was added: %w", err)
					}
					return fmt.Errorf("%w\nThe test message did not arrive, so nothing was added. To add it all the same, say --no-test", err)
				}
			}
			c.Channels = append(c.Channels, ch)
			if err := save(); err != nil {
				return err
			}
			fmt.Printf("Workflows on this device can now tell %s: %s.\n", ch.Name, ch.Where())
			if !*noTest {
				fmt.Printf("A test message arrived there. Look for \"A test from %s\".\n", device)
			}
			return nil

		case args[0] == "set":
			flows, err := readFlows(*file, *page)
			if err != nil {
				return err
			}
			c.Flows = flows
			if err := save(); err != nil {
				return err
			}
			fmt.Printf("This device now has %d workflow(s). Each acts on what happens from now on.\n", len(c.Flows))
			notRunning()
			return nil
		case args[0] == "remove":
			n := len(c.Flows)
			c.Flows = slices.DeleteFunc(c.Flows, func(f flow.Flow) bool { return f.Name == args[1] })
			if len(c.Flows) == n {
				return fmt.Errorf("there is no workflow named %q; see them with 'knk workflows'", args[1])
			}
			if err := save(); err != nil {
				return err
			}
			fmt.Printf("The workflow %s is gone.\n", args[1])
			return nil
		default: // test
			did, err := flow.Try(ctx, c, args[1], network, device)
			for _, line := range did {
				fmt.Println(line)
			}
			return err
		}
	}
}

// workflowsNow reads the workflows of this device: from knock if it runs,
// from the file if it does not and the file may be read.
func workflowsNow() (s node.Status, running bool, err error) {
	if s, err = node.ReadStatus(statusSocket); err == nil {
		return s, true, nil
	}
	c, err := flow.Load(string(stateDir()))
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return s, false, errors.New("knock is not running on this device, and its settings belong to the administrator; run it with sudo")
		}
		return s, false, err
	}
	s = node.Status{Workflows: c.Flows, Channels: c.Places()}
	for _, f := range c.Flows {
		s.WorkflowStatus = append(s.WorkflowStatus, flow.Status{Name: f.Name, Off: f.Off})
	}
	return s, false, nil
}

func showWorkflows() error {
	s, _, err := workflowsNow()
	if err != nil {
		return err
	}
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	return e.Encode(flowsFile{append([]flow.Flow{}, s.Workflows...)})
}

func listWorkflows(asJSON bool) error {
	s, running, err := workflowsNow()
	if err != nil {
		return err
	}
	if asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		return e.Encode(struct {
			Running   bool          `json:"running"`
			Problem   string        `json:"problem,omitempty"`
			Channels  []flow.Place  `json:"channels"`
			Workflows []flow.Flow   `json:"workflows"`
			Status    []flow.Status `json:"status"`
			Prepared  []flow.Draft  `json:"prepared"`
		}{running, s.WorkflowProblem, append([]flow.Place{}, s.Channels...), append([]flow.Flow{}, s.Workflows...), append([]flow.Status{}, s.WorkflowStatus...), append([]flow.Draft{}, s.Prepared...)})
	}
	if s.WorkflowProblem != "" {
		fmt.Printf("No workflow runs, because the settings cannot be used: %s\n\n", s.WorkflowProblem)
	}
	if len(s.Channels) == 0 && len(s.Workflows) == 0 {
		fmt.Println("This device has no workflows. Add a channel with 'sudo knk workflows channel add', then build workflows in the dashboard or with 'knk workflows set'.")
		return nil
	}
	w := table()
	fmt.Fprintln(w, "CHANNEL\tKIND\tLEADS TO")
	for _, p := range s.Channels {
		fmt.Fprintf(w, "%s\t%s\t%s\n", p.Name, p.Kind, p.Where)
	}
	w.Flush()
	fmt.Println()
	w = table()
	fmt.Fprintln(w, "WORKFLOW\tWHEN\tDOES\tRUNS\tLAST\tSTATE")
	for i, f := range s.Workflows {
		st := flow.Status{}
		if i < len(s.WorkflowStatus) {
			st = s.WorkflowStatus[i]
		}
		last, state := "-", "ok"
		if !st.Last.IsZero() {
			last = st.Last.Local().Format("2 Jan 15:04")
		}
		switch {
		case f.Off:
			state = "off"
		case st.Error != "":
			state = st.Error
		case st.Waiting > 0:
			state = fmt.Sprintf("%d message(s) on the way", st.Waiting)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\n", f.Name, whenWords(f), doesWords(f), st.Runs, last, state)
	}
	w.Flush()
	if len(s.Prepared) > 0 {
		fmt.Println("\nPrepared for an admin to sign (nothing has changed):")
		for _, d := range s.Prepared {
			fmt.Printf("  %s. By %s on %s, because: %s\n", d.Text(), d.Flow, d.Made.Local().Format("2 Jan 15:04"), d.Why)
		}
	}
	if !running {
		fmt.Println("\nknock is not running on this device, so no workflow runs now.")
	}
	return nil
}

func whenWords(f flow.Flow) string {
	for _, t := range flow.Triggers {
		if t.Event == f.On.Event {
			s := strings.ToLower(t.Words[:1]) + t.Words[1:]
			if f.On.Event == "expires_soon" {
				s = fmt.Sprintf("a device expires within %d days", f.On.Days)
			}
			if len(f.If) > 0 {
				s += fmt.Sprintf(" (%d condition(s))", len(f.If))
			}
			return s
		}
	}
	return f.On.Event
}

func doesWords(f flow.Flow) string {
	var out []string
	for _, s := range f.Do {
		if s.Kind == "tell" {
			out = append(out, "tell "+s.Channel)
		} else {
			out = append(out, "prepare: "+strings.ToLower(flow.Draft{Change: s.Change, Device: "the device", Days: s.Days, Group: s.Group}.Text()))
		}
	}
	return strings.Join(out, "; ")
}

// What follows is for the dashboard. The page never holds an address or a
// password of a channel: it names channels, and the windows of this
// computer ask for what is secret.

type webTrigger struct {
	Event  string `json:"event"`
	Words  string `json:"words"`
	About  string `json:"about"`
	Device bool   `json:"device"`
}

// webWord is one of the things the builder offers, in words.
type webWord struct {
	Key   string `json:"key"`
	Words string `json:"words"`
	Not   string `json:"not,omitempty"`
	About string `json:"about"`
}

type webWorkflows struct {
	Joined   bool          `json:"joined"`
	Running  bool          `json:"running"`
	Device   string        `json:"device,omitempty"`
	Problem  string        `json:"problem,omitempty"`
	Flows    []flow.Flow   `json:"flows"`
	Status   []flow.Status `json:"status"`
	Channels []flow.Place  `json:"channels"`
	Prepared []flow.Draft  `json:"prepared"`
	Triggers []webTrigger  `json:"triggers"`
	Fields   []webWord     `json:"fields"`
	Changes  []webWord     `json:"changes"`
	Kinds    []webWord     `json:"kinds"`
	MaxSteps int           `json:"max_steps"`
	MaxConds int           `json:"max_conds"`
	MaxFlows int           `json:"max_flows"`
	// Trying says whether the administrator's side is being asked, and what
	// went wrong the last time.
	Trying connecting `json:"trying"`
}

const dismissedFile = "workflow-dismissed.json"

// workflowsHere tells the page what there is to build with and what is built.
func (d *dash) workflowsHere(context.Context, *session, []byte) (any, error) {
	out := webWorkflows{Flows: []flow.Flow{}, Status: []flow.Status{}, Channels: []flow.Place{}, Prepared: []flow.Draft{},
		MaxSteps: flow.MaxSteps, MaxConds: flow.MaxConds, MaxFlows: flow.MaxFlows}
	for _, t := range flow.Triggers {
		out.Triggers = append(out.Triggers, webTrigger{t.Event, t.Words, t.About, t.Device})
	}
	for _, f := range flow.Fields {
		out.Fields = append(out.Fields, webWord{f.Field, f.Is, f.IsNot, f.About})
	}
	for _, c := range flow.Changes {
		out.Changes = append(out.Changes, webWord{Key: c.Change, Words: c.Words, About: c.About})
	}
	for _, k := range flow.ChannelKinds {
		out.Kinds = append(out.Kinds, webWord{Key: k.Kind, Words: k.Name, About: k.Needs})
	}
	d.mu.Lock()
	out.Trying = d.trying
	d.mu.Unlock()
	if _, err := os.Stat(string(stateDir())); err == nil {
		out.Joined = true
	}
	st, err := node.ReadStatus(statusSocket)
	if err != nil {
		return out, nil
	}
	out.Joined, out.Running, out.Device, out.Problem = true, true, st.Name, st.WorkflowProblem
	out.Flows, out.Status, out.Channels = append(out.Flows, st.Workflows...), append(out.Status, st.WorkflowStatus...), append(out.Channels, st.Channels...)
	var gone []string
	if dir, err := adminDir(); err == nil {
		dir.Load(dismissedFile, &gone)
	}
	for _, p := range st.Prepared {
		if !slices.Contains(gone, p.ID) {
			out.Prepared = append(out.Prepared, p)
		}
	}
	return out, nil
}

// dismissPrepared hides a prepared change on this computer. Nothing was
// signed, so there is nothing to undo; the note itself goes when it is old.
func dismissPrepared(_ context.Context, _ *session, body []byte) (any, error) {
	in, err := read[struct{ ID string }](body)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(in.ID, "draft-") || len(in.ID) > 40 {
		return nil, errors.New("there is no such prepared change")
	}
	dir, err := adminDir()
	if err != nil {
		return nil, err
	}
	var gone []string
	dir.Load(dismissedFile, &gone)
	if !slices.Contains(gone, in.ID) {
		gone = append(gone, in.ID)
	}
	if len(gone) > 500 {
		gone = gone[len(gone)-500:]
	}
	if err := os.MkdirAll(string(dir), 0o700); err != nil {
		return nil, err
	}
	return struct{}{}, dir.Save(dismissedFile, gone)
}

// saveWorkflows replaces this computer's workflows with the ones the page built.
func (d *dash) saveWorkflows(_ context.Context, _ *session, body []byte) (any, error) {
	in, err := read[flowsFile](body)
	if err != nil {
		return nil, err
	}
	st, err := node.ReadStatus(statusSocket)
	if err != nil {
		return nil, errors.New("knock is not running on this computer, so its workflows cannot be changed from here; connect this computer first")
	}
	// Checked here first, so that nobody is asked for a password for
	// something that would be refused. The channels are known by name only.
	probe := flow.Config{Flows: slices.Clone(in.Flows)}
	for _, p := range st.Channels {
		probe.Channels = append(probe.Channels, flow.Channel{Name: p.Name, Kind: "slack", URL: "https://example.invalid/"})
	}
	if err := probe.Check(); err != nil {
		return nil, err
	}
	d.work.Add(1)
	defer d.work.Done()
	scratch, err := scratchDir("knock-workflows-")
	if err != nil {
		return nil, err
	}
	file := filepath.Join(scratch, "workflows")
	b, _ := json.Marshal(flowsFile{probe.Flows})
	if err := os.WriteFile(file, b, 0o600); err != nil {
		os.RemoveAll(scratch)
		return nil, err
	}
	if err := d.elevate(fmt.Sprintf("knock wants to save %d workflow(s) on this computer.", len(probe.Flows)), scratch, "workflows", "set", "--page", "--file="+file); err != nil {
		os.RemoveAll(scratch)
		return nil, err
	}
	return struct{}{}, nil
}

// addChannel adds a place to tell. What is secret about it is asked for in a
// window of this computer and never passes through the page.
func (d *dash) addChannel(ctx context.Context, _ *session, body []byte) (any, error) {
	in, err := read[struct {
		Kind, Name, Server, User, From string
		To                             []string
		Auth, Sign, Plain              bool
	}](body)
	if err != nil {
		return nil, err
	}
	d.work.Add(1)
	defer d.work.Done()
	ch := flow.Channel{Kind: in.Kind, Name: strings.TrimSpace(in.Name), URL: strings.TrimSpace(in.Server), User: strings.TrimSpace(in.User), From: strings.TrimSpace(in.From), To: in.To, Plain: in.Plain}
	if ch.Name == "" {
		ch.Name = ch.Kind
	}
	// Everything that is not secret is checked before anyone is asked.
	probe := ch
	probe.To = slices.Clone(ch.To)
	if probe.Kind != "email" {
		probe.URL = "https://example.invalid/"
	} else if probe.User != "" {
		probe.Secret = "-"
	}
	if err := probe.Check(); err != nil {
		return nil, err
	}
	// What goes on is what the check made of it, not what was typed.
	ch.From, ch.To = probe.From, probe.To
	if ch.Kind == "email" {
		ch.URL = probe.URL
	}
	args := []string{"workflows", "channel", "add", ch.Kind, "--page", "--name=" + ch.Name}
	var asks [][3]string // the flag, the file's name, what to ask
	secret := "\n\nIt is a secret, which is why this window asks for it and the page does not. It is kept on this computer, where only the administrator can read it."
	switch ch.Kind {
	case "slack":
		asks = append(asks, [3]string{"--url-file=", "url", "Paste the incoming webhook's address.\n\nSlack gives you one under Apps, Incoming Webhooks; Mattermost and Rocket.Chat have the same. Whoever has the address can post to the channel." + secret})
	case "web":
		asks = append(asks, [3]string{"--url-file=", "url", "Paste the web address that takes the messages.\n\nIt may hold a token, so this window asks for it and the page does not."})
		if in.Auth {
			asks = append(asks, [3]string{"--key-file=", "key", "Paste the token that the address wants in the Authorization header." + secret})
		}
		if in.Sign {
			asks = append(asks, [3]string{"--sign-file=", "sign", "Type the secret that this computer and the address share. Each request is signed with it, so that the other side can tell that it comes from here."})
		}
	case "email":
		args = append(args, "--server="+ch.URL, "--from="+ch.From, "--to="+strings.Join(ch.To, ","))
		if ch.User != "" {
			args = append(args, "--user="+ch.User)
			asks = append(asks, [3]string{"--key-file=", "key", "Type the password of " + ch.User + " on the mail server." + secret})
		}
	}
	if ch.Plain {
		args = append(args, "--plain")
	}
	scratch := ""
	if len(asks) > 0 {
		if scratch, err = scratchDir("knock-workflows-"); err != nil {
			return nil, err
		}
	}
	for _, a := range asks {
		typed, err := askWindow(ctx, a[2], "Continue", true)
		if err == nil && strings.TrimSpace(typed) == "" {
			err = errors.New("nothing was typed, so nothing was added")
		}
		file := filepath.Join(scratch, a[1])
		if err == nil {
			err = os.WriteFile(file, []byte(strings.TrimSpace(typed)), 0o600)
		}
		if err != nil {
			os.RemoveAll(scratch)
			return nil, instead(err, "sudo knk workflows channel add "+ch.Kind)
		}
		args = append(args, a[0]+file)
	}
	if err := d.elevate("knock wants to let this computer's workflows tell "+ch.Name+".", scratch, args...); err != nil {
		if scratch != "" {
			os.RemoveAll(scratch)
		}
		return nil, err
	}
	return struct{}{}, nil
}

// workflowDo runs one of the commands that need no more than a name.
func (d *dash) workflowDo(_ context.Context, _ *session, body []byte) (any, error) {
	in, err := read[struct{ What, Name string }](body)
	if err != nil {
		return nil, err
	}
	if probe := (flow.Channel{Name: in.Name, Kind: "slack", URL: "https://example.invalid/"}); probe.Check() != nil {
		return nil, errors.New("there is nothing of that name")
	}
	switch in.What {
	case "channel-test":
		return struct{}{}, d.elevate("knock wants to send a test message to "+in.Name+".", "", "workflows", "channel", "test", in.Name, "--page")
	case "channel-remove":
		return struct{}{}, d.elevate("knock wants to forget the channel "+in.Name+" on this computer.", "", "workflows", "channel", "remove", in.Name, "--page")
	case "test":
		return struct{}{}, d.elevate("knock wants to run the workflow "+in.Name+" once, with a made-up event.", "", "workflows", "test", in.Name, "--page")
	}
	return nil, errors.New("there is no such thing to do")
}
