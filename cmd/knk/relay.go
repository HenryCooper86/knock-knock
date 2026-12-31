package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// A relay is a device that carries packets between two devices that cannot
// reach each other directly, in place of a server. An admin signs which
// devices are relays, so no server can add one.

func relayCommand(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	yes := fs.Bool("yes", false, "change it without asking")
	return func(args []string) error {
		switch {
		case len(args) == 1 && args[0] == "list":
			return listRelays(ctx)
		case len(args) == 2 && (args[0] == "add" || args[0] == "remove"):
			return setRelay(ctx, args[1], args[0] == "add", *yes)
		}
		return errors.New("use 'knk relay add <device>', 'knk relay remove <device>' or 'knk relay list'")
	}
}

func listRelays(ctx context.Context) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	relays := s.log.Relays()
	if len(relays) == 0 {
		fmt.Println("No device is a relay. Devices that cannot reach each other directly send through a server.\nTo make one: knk relay add <device>")
		return nil
	}
	w := table()
	fmt.Fprintln(w, "RELAY\tADDRESS\tRUNS")
	for _, d := range relays {
		runs := "not heard from"
		if rep, ok := s.said[d.Identity]; ok {
			runs = "knock " + cmp.Or(rep.Knock, "of an unknown version")
			if !trust.AtLeast(rep.Knock, trust.RelaysSince) {
				runs += ", too old to carry"
			}
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", d.Name, d.IP, runs)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Println("\nA relay carries only once it is started for it: 'sudo knk up --relay', or under This computer in the dashboard.\n'knk status' on a relay says whether it carries, and on any device which relays it reaches.")
	return nil
}

// relayMeans says what making a device a relay, or ending that, does.
func relayMeans(name string, on bool) []string {
	if !on {
		return []string{
			fmt.Sprintf("Devices stop sending through %s at once. Those that cannot reach each other directly send through another relay, or through a server.", name),
		}
	}
	return []string{
		fmt.Sprintf("Devices that cannot reach each other directly would send through %s instead of through a server. That is often faster, and goes on working when no server can be reached.", name),
		fmt.Sprintf("%s cannot read or change what it carries: it is encrypted between the two devices. It does see which devices talk to each other, when and how much, as a server does today.", name),
		fmt.Sprintf("It works best on a device that stays switched on and has a public address, or a forwarded UDP port. Every device keeps a path to %s.", name),
	}
}

// relayNotes warns before a change to relays about what cannot read it.
func relayNotes(l *trust.Log, said map[trust.Key]trust.Report) (notes []string) {
	if len(l.Relays()) == 0 {
		notes = append(notes, fmt.Sprintf("A device as a relay needs knock %s or newer on every server and device. Update the servers first: an older one refuses this change.", trust.RelaysSince))
	}
	if note := olderNote(l, said, trust.RelaysSince); note != "" {
		notes = append(notes, note)
	}
	return
}

// olderNote names the devices that said they run a knock from before since,
// and what that means for a change they cannot read.
func olderNote(l *trust.Log, said map[trust.Key]trust.Report, since string) string {
	var old []string
	for _, d := range l.Devices() {
		// One that is heard from and names no version is older still.
		if rep, ok := said[d.Identity]; ok && !trust.AtLeast(rep.Knock, since) {
			old = append(old, d.Name)
		}
	}
	if len(old) == 0 {
		return ""
	}
	runs := "run"
	if len(old) == 1 {
		runs = "runs"
	}
	return fmt.Sprintf("%s %s an older knock. Until it is updated it will not take this change or any after it, and keeps the rules and networks it has now. A device that has not been heard from is not listed: nobody knows what it runs.", strings.Join(old, ", "), runs)
}

// relayAdvice says what is left to do once a device is a relay.
func relayAdvice(name string) string {
	return fmt.Sprintf("%s carries nothing until it agrees. On %s, start knock with: sudo knk up --relay\n(or 'sudo knk service install --relay', or tick it under This computer in the dashboard).", name, name)
}

func setRelay(ctx context.Context, name string, on, yes bool) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	d, err := findDevice(s.log, name)
	if err != nil {
		return err
	}
	c := trust.SetRelay{Device: d.Identity, On: on}
	// What could not be signed is refused before anything is shown.
	if err := s.log.CheckRelay(c); err != nil {
		return err
	}
	for _, line := range relayMeans(name, on) {
		fmt.Println(line)
	}
	for _, note := range relayNotes(s.log, s.said) {
		fmt.Println("Note:", note)
	}
	if !yes {
		question := "\nMake it a relay?"
		if !on {
			question = "\nStop it being a relay?"
		}
		if err := confirm(question); err != nil {
			return err
		}
	}
	if err := s.setRelay(ctx, c); err != nil {
		return err
	}
	if !on {
		fmt.Printf("%s is no longer a relay.\n", name)
		return nil
	}
	fmt.Printf("%s is now a relay.\n%s\n", name, relayAdvice(name))
	return nil
}

// setRelay signs c only if the network is still as it was when shown.
func (s *session) setRelay(ctx context.Context, c trust.SetRelay) error {
	head := s.log.Head()
	return s.submit(ctx, func(l *trust.Log) (trust.Signed, error) {
		if l.Head() != head {
			return trust.Signed{}, errors.New("the network changed in the meantime; try again")
		}
		return l.SignSetRelay(s.key, c.Device, c.On)
	})
}

// relayPreview is what an admin sees before a device becomes a relay, or
// stops being one. The ID covers all of it and the state of the network.
type relayPreview struct {
	ID     string   `json:"id"`
	Device string   `json:"device"`
	On     bool     `json:"on"`
	Means  []string `json:"means"`
	Notes  []string `json:"notes"`
}

// relaySet answers first with what the change means, and makes it only once
// the page has confirmed exactly that.
func relaySet(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		Device    string
		On        bool
		Confirmed string
	}](body)
	if err != nil {
		return nil, err
	}
	d, err := findDevice(s.log, in.Device)
	if err != nil {
		return nil, err
	}
	c := trust.SetRelay{Device: d.Identity, On: in.On}
	if err := s.log.CheckRelay(c); err != nil {
		return nil, err
	}
	now := relayPreview{Device: d.Name, On: in.On, Means: relayMeans(d.Name, in.On), Notes: append([]string{}, relayNotes(s.log, s.said)...)}
	now.ID = digest(c, s.log.Head(), now)
	if now.ID != in.Confirmed {
		return map[string]any{"confirm": now}, nil
	}
	if err := s.setRelay(ctx, c); err != nil {
		return nil, err
	}
	return struct{}{}, nil
}
