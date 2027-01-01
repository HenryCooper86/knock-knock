package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// servers returns the network's servers: the admin's list, or the one that the
// network was created on.
func (s *session) servers() []trust.Server {
	if s.log != nil {
		if list := s.log.Servers(); len(list) > 0 {
			return list
		}
	}
	return []trust.Server{{Addr: s.Server, Key: s.ServerKey}}
}

func serverCommand(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	yes := fs.Bool("yes", false, "do not ask first")
	return func(args []string) error {
		if len(args) == 0 || len(args) != map[string]int{"list": 1, "add": 2, "remove": 2}[args[0]] {
			return errors.New("use 'knk server add -', 'knk server list' or 'knk server remove <address>'")
		}
		var l link.Link
		if args[0] == "add" {
			raw, err := readSecret(args[1])
			if err != nil {
				return err
			}
			if l, err = link.Parse(raw); err != nil {
				return err
			}
			if l.Kind != link.Claim {
				return errors.New("this is not a claim link; a new server prints one when it first starts")
			}
		}
		s, err := open(ctx)
		if err != nil {
			return err
		}
		switch args[0] {
		case "list":
			return s.listServers(ctx)
		case "add":
			if len(s.log.Servers()) == 0 && !*yes {
				if err := confirm("Devices with a version of knock from before this feature will stop getting changes,\nsuch as removals, so update knock on every device first. Add the server?"); err != nil {
					return err
				}
			}
			err = s.addServer(ctx, l)
		case "remove":
			err = s.removeServer(ctx, args[1])
		}
		if err != nil {
			return err
		}
		switch args[0] {
		case "add":
			fmt.Printf("Added %s.\n", l.Servers[0].Addr)
		case "remove":
			fmt.Printf("Removed %s. Keep it running, if it still does, until the list below no longer shows it.\nDelete its data if you want to add it again later.\n\n", args[1])
		}
		return s.settle(ctx)
	}
}

func (s *session) addServer(ctx context.Context, l link.Link) error {
	added := l.Servers[0]
	list := s.servers()
	if slices.Contains(list, added) {
		return errors.New("this server is already part of the network")
	}
	c, err := api.NewClient(s.key, added)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := s.submitAfter(ctx, func(g *trust.Log) (trust.Signed, error) {
		if now := g.Servers(); len(now) > 0 {
			list = now
		}
		all := append(slices.Clone(list), added)
		if err := trust.CheckServers(all); err != nil {
			return trust.Signed{}, err
		}
		return g.SignServers(s.key, all)
	}, func(e trust.Signed) error {
		// The new server must know its network before the others look for it.
		return c.Enlist(ctx, l.Secret, s.log.Since(0)[0], e)
	}); err != nil {
		return err
	}
	return nil
}

func (s *session) removeServer(ctx context.Context, addr string) error {
	if err := s.submit(ctx, func(g *trust.Log) (trust.Signed, error) {
		list := g.Servers()
		rest := slices.DeleteFunc(slices.Clone(list), func(x trust.Server) bool { return x.Addr == addr })
		if len(rest) == len(list) {
			return trust.Signed{}, fmt.Errorf("no server %q; see 'knk server list'", addr)
		}
		if len(rest) == 0 {
			return trust.Signed{}, errors.New("this is the only server; add another one first")
		}
		if err := s.keepsCopy(ctx, rest); err != nil {
			return trust.Signed{}, err
		}
		return g.SignServers(s.key, rest)
	}); err != nil {
		return err
	}
	return nil
}

// copyWait is how long a server that was just added gets to receive its copy.
// The active server looks every two seconds.
var copyWait = 10 * time.Second

// keepsCopy makes sure that a server which stays has the complete log. A new
// server takes nothing from one that is off the list, so without this the
// network could be left to servers that never get a copy, and nobody could
// change it any more.
func (s *session) keepsCopy(ctx context.Context, stay []trust.Server) error {
	for start := time.Now(); ; {
		list, err := s.serverStates(ctx)
		if err == nil && slices.ContainsFunc(list, func(x api.ServerState) bool {
			return x.Current && slices.ContainsFunc(stay, func(y trust.Server) bool { return y.Key == x.Key })
		}) {
			return nil
		}
		if time.Since(start) > copyWait {
			if err != nil {
				return err
			}
			return errors.New("none of the servers that would stay has a complete copy of the network yet, so nothing was changed; wait until one has, or check that the servers can reach each other")
		}
		if !sleepFor(ctx, 250*time.Millisecond) {
			return ctx.Err()
		}
	}
}

// settle waits a moment for the servers to follow the new list, then shows it.
func (s *session) settle(ctx context.Context) error {
	if err := s.client.SetServers(s.servers()); err != nil {
		return err
	}
	for start := time.Now(); time.Since(start) < 20*time.Second; {
		list, err := s.serverStates(ctx)
		if err == nil && settled(list) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return s.listServers(ctx)
}

// serverStates asks how the servers are doing. Their addresses come from the
// signed log, because the answer is not to be trusted with more.
func (s *session) serverStates(ctx context.Context) ([]api.ServerState, error) {
	list, err := s.client.Servers(ctx)
	list = slices.DeleteFunc(list, func(x api.ServerState) bool { _, ok := s.log.WasServer(x.Key); return !ok })
	for i := range list {
		list[i].Addr, _ = s.log.WasServer(list[i].Key)
	}
	return list, err
}

func settled(list []api.ServerState) bool {
	voters := 0
	for _, x := range list {
		if !x.Current || x.Leaving {
			return false
		}
		if x.Voter {
			voters++
		}
	}
	return voters == len(list)-1+len(list)%2
}

func (s *session) listServers(ctx context.Context) error {
	if len(s.log.Servers()) == 0 {
		fmt.Printf("%s is the only server. Add two more with 'knk server add -' so that any one of them can fail.\n", s.Server)
		return nil
	}
	list, err := s.serverStates(ctx)
	if err != nil {
		return err
	}
	w := table()
	fmt.Fprintln(w, "SERVER\tSTATE")
	voters, current := 0, 0
	leaving := 0
	for _, x := range list {
		if x.Leaving {
			leaving++
			fmt.Fprintf(w, "%s\tremoved, but still needed: do not stop it yet\n", x.Addr)
			continue
		}
		if x.Voter {
			voters++
		}
		if x.Current && x.Voter {
			current++
		}
		fmt.Fprintf(w, "%s\t%s\n", x.Addr, serverState(x))
	}
	w.Flush()
	fmt.Println()
	fmt.Println(advice(len(list)-leaving, voters, current))
	return nil
}

func serverState(x api.ServerState) string {
	switch {
	case x.Active:
		return "active"
	case x.Leaving:
		return "removed, but still needed"
	case !x.Online:
		return "cannot be reached by the active server"
	case !x.Current:
		return "catching up"
	}
	return "standby, has a complete copy"
}

func advice(servers, voters, current int) string {
	switch {
	case servers == 1:
		return "There is no other server. If it fails, devices stay connected but nothing can be changed."
	case servers == 2:
		return "The second server keeps a copy but cannot take over by itself, because it cannot tell a failed\nserver from a broken connection. Add a third so that any one of them can fail."
	case voters < 3:
		return "No server can take over yet. This needs at least two others that are reachable and have a complete copy."
	case current < voters:
		return fmt.Sprintf("The network keeps working while at least %d of %d servers can reach each other. Repair or replace\nthe others: 'knk server remove', then 'knk server add'.", voters/2+1, voters)
	}
	return fmt.Sprintf("Any %d of %d can fail without interrupting the network.", (voters-1)/2, servers)
}

func confirm(question string) error {
	fmt.Printf("%s [y/N] ", question)
	answer, _ := stdin.ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(answer)); a == "y" || a == "yes" {
		return nil
	}
	return errors.New("nothing was changed")
}
