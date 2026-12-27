package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"

	"knock-knock/internal/api"
	"knock-knock/internal/node"
	"knock-knock/internal/oidc"
	"knock-knock/internal/trust"
)

func signInCommand(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	secret := fs.String("client-secret", "", "for providers that require one from desktop programs; every device can read it")
	return func(args []string) error {
		if len(args) == 0 || len(args) != map[string]int{"show": 1, "off": 1, "set": 3}[args[0]] {
			return errors.New("use 'knock sign-in set <provider address> <client ID>', 'knock sign-in show' or 'knock sign-in off'")
		}
		s, err := open(ctx)
		if err != nil {
			return err
		}
		if args[0] == "show" {
			if c, _ := s.log.SignIn(); c.Issuer != "" {
				fmt.Printf("People can sign in with %s (client ID %s).\n", c.Issuer, c.ClientID)
			} else {
				fmt.Println("Signing in is off. Devices are approved by the code they show.")
			}
			return nil
		}
		var c trust.SignIn
		if args[0] == "set" {
			c = trust.SignIn{Issuer: args[1], ClientID: args[2], ClientSecret: *secret}
			if err := oidc.Check(ctx, c.Issuer); err != nil {
				return err
			}
		}
		if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignSignIn(s.key, c) }); err != nil {
			return err
		}
		if c.Issuer == "" {
			fmt.Println("Signing in is off.")
			return nil
		}
		fmt.Printf("People can now sign in with %s when they add a device with 'knock link'.\nYou still approve each device. The email address you see is verified by this computer, not by the server.\nLinks from 'knock link' made before now do not offer it.\n", c.Issuer)
		return nil
	}
}

// signInHere shows the provider's page to whoever is at this device.
func signInHere(port int) node.SignInFunc {
	return func(ctx context.Context, s trust.SignIn, nonce string) (string, error) {
		remove := func() {}
		defer func() { remove() }()
		return oidc.SignIn(ctx, s, nonce, port, func(url string) {
			fmt.Printf("Or show the admin who you are: sign in at %s, in a browser on this device:\n\n  %s\n\n", s.Issuer, url)
			// Never run a browser as root.
			if uid, err := strconv.Atoi(os.Getenv("SUDO_UID")); err == nil && uid > 0 {
				if r, err := showPage("/tmp", url, uid); err == nil {
					remove = r
				}
			}
		})
	}
}

// who returns the email address that a waiting device's owner proved, or
// nothing if they did not sign in.
func who(ctx context.Context, v *oidc.Verifier, l *trust.Log, b api.JoinBody) (string, error) {
	c, _ := l.SignIn()
	if b.IDToken == "" || c.Issuer == "" {
		return "", nil
	}
	if !v.For(c) {
		v = oidc.NewVerifier(c)
	}
	return v.Verify(ctx, b.IDToken, trust.JoinNonce(b.Entry))
}
