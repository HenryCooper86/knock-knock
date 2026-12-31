package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"sync"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/oidc"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

func signInCommand(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	secret := fs.String("client-secret", "", "for providers that require one from desktop programs; every device can read it")
	byCode := fs.Bool("by-code", false, "also let people sign in on another device, by a code this one shows; for devices without a browser")
	yes := fs.Bool("yes", false, "with --by-code: do not ask before turning it on")
	return func(args []string) error {
		if len(args) == 0 || len(args) != map[string]int{"show": 1, "off": 1, "set": 3}[args[0]] {
			return errors.New("use 'knk sign-in set <provider address> <client ID>', 'knk sign-in show' or 'knk sign-in off'")
		}
		s, err := open(ctx)
		if err != nil {
			return err
		}
		if args[0] == "show" {
			if c, _ := s.log.SignIn(); c.Issuer != "" {
				fmt.Printf("People can sign in with %s (client ID %s).\n", c.Issuer, c.ClientID)
				if c.ByCode {
					fmt.Println("They can also sign in on another device, by a code that the new device shows.")
				}
			} else {
				fmt.Println("Signing in is off. Devices are approved by the code they show.")
			}
			return nil
		}
		var c trust.SignIn
		if args[0] == "set" {
			c = trust.SignIn{Issuer: args[1], ClientID: args[2], ClientSecret: *secret, ByCode: *byCode}
			if err := oidc.Check(ctx, c); err != nil {
				return err
			}
			if c.ByCode {
				for _, line := range byCodeMeans() {
					fmt.Println(line)
				}
				for _, note := range byCodeNotes(s.log, s.said) {
					fmt.Println("Note:", note)
				}
				if !*yes {
					if err := confirm("\nLet people sign in by a code?"); err != nil {
						return err
					}
				}
			}
		}
		head := s.log.Head()
		if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) {
			if c.ByCode && l.Head() != head {
				return trust.Signed{}, errors.New("the network changed in the meantime; try again")
			}
			return l.SignSignIn(s.key, c)
		}); err != nil {
			return err
		}
		if c.Issuer == "" {
			fmt.Println("Signing in is off.")
			return nil
		}
		fmt.Printf("People can now sign in with %s when they add a device with 'knk link'.\nYou still approve each device. The email address you see is verified by this computer, not by the server.\nLinks from 'knk link' made before now do not offer it.\n", c.Issuer)
		return nil
	}
}

// byCodeMeans says what letting people sign in by a code does.
func byCodeMeans() []string {
	return []string{
		"A new device then also shows a short code and an address. Its owner opens the address on any other device, a phone for one, signs in there and types the code. That is for devices without a browser: a server, a computer reached over SSH.",
		"It is weaker than signing in on the device itself. Whoever types the code signs in for the device that shows it, wherever that device is: someone who holds a join link can ask a member to type a code for them, and their device then shows that member's email address to you.",
		"So let in only a device you expect from that person, and tell people to type a code only for a device of their own.",
		"The provider has a switch of its own for this, and that one is what counts: this setting only tells devices to offer a code. In Pocket ID it is \u201cAllow device code sign-in\u201d on the client. Turn it on there for this to work, and keep it off there for as long as this is off here. Not every provider can tie a code to one device as knock needs; Pocket ID can. Try it with one device after turning it on.",
	}
}

// byCodeNotes warns before sign-in by a code is turned on about what cannot
// read the setting.
func byCodeNotes(l *trust.Log, said map[trust.Key]trust.Report) (notes []string) {
	notes = append(notes, fmt.Sprintf("Signing in by a code needs knock %s or newer on every server and device. Update the servers first: an older one refuses this change.", trust.SignInByCodeSince))
	if note := olderNote(l, said, trust.SignInByCodeSince); note != "" {
		notes = append(notes, note)
	}
	return
}

// signInHere shows whoever is at this device how to sign in.
func signInHere(port int) node.SignInFunc {
	return signInWith(port, func(format string, a ...any) { fmt.Printf(format, a...) })
}

// signInWith is signInHere with the place its words go to.
func signInWith(port int, say func(format string, a ...any)) node.SignInFunc {
	return func(ctx context.Context, s trust.SignIn, nonce string) (string, error) {
		remove := func() {}
		// said is closed once this way has been offered, or cannot be.
		said, once := make(chan struct{}), sync.Once{}
		here := func() (string, error) {
			defer once.Do(func() { close(said) })
			token, _, err := oidc.SignIn(ctx, s, nonce, oidc.Browser{Port: port, Open: func(url string) {
				say("Or show the admin who you are: sign in at %s, in a browser on this device:\n\n  %s\n\n", s.Issuer, url)
				// Never run a browser as root.
				if uid, err := strconv.Atoi(os.Getenv("SUDO_UID")); err == nil && uid > 0 {
					if r, err := showPage("/tmp", url, uid); err == nil {
						remove = r
					}
				}
				once.Do(func() { close(said) })
			}})
			return token, err
		}
		if !s.ByCode {
			defer func() { remove() }()
			return here()
		}
		// Both ways are open at once, and the first that someone uses counts.
		ctx, stop := context.WithCancel(ctx)
		defer stop()
		type answer struct {
			way, token string
			err        error
		}
		got := make(chan answer, 2)
		go func() { t, err := here(); got <- answer{"The browser on this device", t, err} }()
		go func() {
			<-said // the way that is safer comes first on the screen
			t, err := oidc.SignInByCode(ctx, s, nonce, func(c oidc.Code) {
				say("Or, if this device has no browser: on another device of yours, open\n\n  %s\n\nsign in, and type this code:  %s\nType a code only for a device of your own.\n\n", c.Address, c.Code)
			})
			got <- answer{"The code for another device", t, err}
		}()
		token := ""
		for range 2 {
			a := <-got
			if a.err == nil {
				token = a.token
				stop() // the other way ends, and the loop waits until it has
				continue
			}
			// Said at once: the other way may stay open for minutes, and a
			// browser that says "see the terminal" must find something there.
			if token == "" && ctx.Err() == nil {
				say("%s signed nobody in: %v\n\n", a.way, a.err)
			}
		}
		remove()
		if token == "" {
			return "", errors.New("neither way to sign in worked")
		}
		return token, nil
	}
}

// who returns what a waiting device's owner proved: their email address, and
// the groups the provider has them in. It is empty if they did not sign in.
func who(ctx context.Context, v *oidc.Verifier, l *trust.Log, b api.JoinBody) (oidc.Person, error) {
	c, _ := l.SignIn()
	if b.IDToken == "" || c.Issuer == "" {
		return oidc.Person{}, nil
	}
	if !v.For(c) {
		v = oidc.NewVerifier(c)
	}
	return v.Verify(ctx, b.IDToken, trust.JoinNonce(b.Entry))
}
