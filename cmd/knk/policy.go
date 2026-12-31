package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"

	"github.com/HenryCooper86/knock-knock/internal/policy"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// parseGroups reads "servers,@web" or "none".
func parseGroups(s string) ([]string, error) {
	out := []string{}
	if s == "none" {
		return out, nil
	}
	for _, g := range strings.Split(s, ",") {
		g = strings.TrimPrefix(strings.TrimSpace(g), "@")
		if !trust.ValidName(g) {
			return nil, fmt.Errorf("%q is not a valid group; use a-z, 0-9 and hyphens, or 'none'", g)
		}
		out = append(out, g)
	}
	return out, nil
}

func formatGroups(gs []string) string {
	if len(gs) == 0 {
		return "-"
	}
	return "@" + strings.Join(gs, " @")
}

func findDevice(l *trust.Log, name string) (trust.Device, error) {
	for _, d := range l.Devices() {
		if d.Name == name {
			return d, nil
		}
	}
	return trust.Device{}, fmt.Errorf("no device is named %q; see 'knk devices'", name)
}

func setGroups(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func(args []string) error {
		groups, err := parseGroups(args[1])
		if err != nil {
			return err
		}
		s, err := open(ctx)
		if err != nil {
			return err
		}
		d, err := findDevice(s.log, args[0])
		if err != nil {
			return err
		}
		before := s.viewOf(s.log)
		if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignSetGroups(s.key, d.Identity, groups) }); err != nil {
			return err
		}
		fmt.Printf("%s is now in: %s\n", d.Name, formatGroups(groups))
		printChanges(policy.Diff(before, s.viewOf(s.log)))
		return nil
	}
}

func printChanges(cs []policy.Change) {
	if len(cs) == 0 {
		fmt.Println("No device's access changes.")
		return
	}
	w := table()
	fmt.Fprintln(w, "FROM\tTO\tGAINS\tLOSES\tRESULT")
	const most = 50
	for _, c := range cs[:min(len(cs), most)] {
		gains, loses := "-", "-"
		if !c.Gained.Empty() {
			gains = c.Gained.String()
		}
		if !c.Lost.Empty() {
			loses = c.Lost.String()
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", c.From.Name, c.To.Name(), gains, loses, c.Now)
	}
	w.Flush()
	if len(cs) > most {
		fmt.Printf("...and %d more\n", len(cs)-most)
	}
}

func policyCommand(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	yes := fs.Bool("yes", false, "apply without asking")
	return func(args []string) error {
		switch {
		case len(args) == 1 && args[0] == "show":
			return showPolicy(ctx)
		case len(args) == 2 && (args[0] == "check" || args[0] == "apply"):
			return changePolicy(ctx, args[1], args[0] == "apply", *yes)
		case len(args) >= 1 && len(args) <= 2 && args[0] == "template":
			for _, t := range policy.Templates {
				if len(args) == 1 {
					fmt.Printf("%-9s %s. %s\n", t.ID, t.Name, t.About)
				} else if t.ID == args[1] {
					fmt.Print(t.Text)
					return nil
				}
			}
			if len(args) == 2 {
				return fmt.Errorf("no template is named %q; see 'knk policy template'", args[1])
			}
			fmt.Fprintln(os.Stderr, "\nSave one to a file with 'knk policy template home > rules.txt', put your devices in its groups\nwith 'knk group', then run 'knk policy apply rules.txt'.")
			return nil
		}
		return errors.New("use 'knk policy show', 'knk policy template', 'knk policy check <file>' or 'knk policy apply <file>'")
	}
}

func showPolicy(ctx context.Context) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	if p := s.log.Policy(); p != nil && len(p.Rules)+len(p.Off)+len(p.Checks)+len(p.Needs) > 0 {
		fmt.Print(policy.Format(p, s.log.Devices(), s.log.Routes()))
		return nil
	}
	fmt.Print(policy.Example)
	fmt.Fprintln(os.Stderr, "\nNothing is allowed yet. Save the text above to a file, add rules, then run 'knk policy apply <file>'.")
	return nil
}

func changePolicy(ctx context.Context, file string, apply, yes bool) error {
	var text []byte
	var err error
	if file == "-" {
		if apply && !yes {
			return errors.New("add --yes to apply a policy from standard input")
		}
		text, err = io.ReadAll(stdin)
	} else {
		text, err = os.ReadFile(file)
	}
	if err != nil {
		return err
	}
	s, err := open(ctx)
	if err != nil {
		return err
	}
	p, warnings, err := policy.Parse(string(text), s.log.Devices(), s.log.Routes())
	if err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Println("Note:", w)
	}
	for _, note := range tooOld(&p, s.log.Policy(), s.log.Devices(), s.said) {
		fmt.Println("Note:", note)
	}
	before := s.viewOf(s.log)
	after := before
	after.Policy = &p
	printChanges(policy.Diff(before, after))
	failed := 0
	for _, r := range policy.Checks(withInvites(after, s.log)) {
		if r.OK {
			fmt.Println("Holds: ", r.Text)
		} else {
			failed++
			fmt.Printf("BROKEN: %s\n        %s\n", r.Text, r.Why)
		}
	}
	if !apply {
		return nil
	}
	if failed > 0 {
		return errors.New("a check does not hold, so this policy cannot be applied; change the rules or the check")
	}
	if !yes {
		if err := confirm("\nApply this policy?"); err != nil {
			return err
		}
	}
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) {
		// What was shown and confirmed must be exactly what gets signed.
		again, _, err := policy.Parse(string(text), l.Devices(), l.Routes())
		if err != nil || !reflect.DeepEqual(again, p) || !reflect.DeepEqual(l.Policy(), before.Policy) || !slices.EqualFunc(l.Routes(), before.Routes, trust.Route.Equal) {
			return trust.Signed{}, errors.New("the network changed in the meantime; run the command again")
		}
		return l.SignPolicy(s.key, p)
	}); err != nil {
		return err
	}
	fmt.Println("Policy applied. Devices enforce it as soon as they receive it.")
	return nil
}

func explain(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func(args []string) error {
		if len(args) != 2 && len(args) != 3 {
			return errors.New("use 'knk explain <from> <to> [service]', for example 'knk explain laptop nas tcp/22'")
		}
		var a *trust.Access
		if len(args) == 3 {
			x, err := trust.ParseAccess(args[2])
			if err != nil {
				return err
			}
			a = &x
		}
		s, err := open(ctx)
		if err != nil {
			return err
		}
		from, err := findDevice(s.log, args[0])
		if err != nil {
			return err
		}
		to, err := findTarget(s.log, args[1])
		if err != nil {
			return err
		}
		if from.Identity == to.Identity {
			return errors.New("a device can always reach itself")
		}
		if to.Route.Through(from.Identity) {
			return fmt.Errorf("%s is on the same network as %s and reaches it directly, so policies do not apply", from.Name, to.Name())
		}
		p := s.log.Policy()
		ok, why := policy.Explain(p, from, to, a)
		// A rule can allow it and the others still refuse the device for what it runs.
		unmet := policy.Unmet(p, from, s.said[from.Identity])
		switch {
		case len(unmet) > 0:
			fmt.Printf("Denied: %s does not meet a requirement, so it can open nothing until it does. It must run:\n", from.Name)
			for _, u := range unmet {
				fmt.Println("  " + u)
			}
			fmt.Println("That is what the device last said about itself.")
			if len(why) > 0 {
				fmt.Println("Once it does, these rules apply:")
			}
		case a == nil:
			fmt.Printf("%s can open on %s: %s\n", from.Name, to.Name(), policy.To(p, from, to))
		case ok:
			fmt.Printf("Allowed: %s can open %s on %s.\n", from.Name, a, to.Name())
		default:
			fmt.Printf("Denied: no rule lets %s open %s on %s.\n", from.Name, a, to.Name())
			if all := policy.To(p, from, to); !all.Empty() {
				fmt.Printf("It can open: %s\n", all)
			}
		}
		for _, r := range why {
			fmt.Printf("  rule %d: %s\n", r.Number, policy.FormatRule(r.Rule, s.log.Devices()))
		}
		fmt.Printf("\n%s is in: %s\n", from.Name, formatGroups(from.Groups))
		if r := to.Route; r.Name != "" {
			fmt.Printf("%s is %s, reached through %s\n", r.Name, formatPrefix(r.Prefix), strings.Join(routerNames(s.log, r), ", then "))
		} else {
			fmt.Printf("%s is in: %s\n", to.Name(), formatGroups(to.Groups))
		}
		return nil
	}
}
