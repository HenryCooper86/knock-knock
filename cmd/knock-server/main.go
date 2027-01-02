// Command knock-server runs the knock-knock control server.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/server"
	"github.com/HenryCooper86/knock-knock/internal/trust"
	"github.com/HenryCooper86/knock-knock/internal/version"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "knock-server:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) > 1 && os.Args[1] == "update" {
		return updateCommand(os.Args[2:])
	}
	data := flag.String("data", "/var/lib/knock-server", "directory for the server database")
	listen := flag.String("listen", ":8443", "address to listen on")
	advertise := flag.String("advertise", "", "host:port devices use to reach this server (required)")
	takeOver := flag.Bool("take-over", false, "make this server continue without the others, then exit; only if most of them are lost for good")
	says := flag.Bool("version", false, "print the version, then exit")
	flag.Usage = func() {
		fmt.Fprint(flag.CommandLine.Output(), "Run the server:\n  knock-server --advertise <host:port> [options]\nInstall the newest release, if this one is older:\n  sudo knock-server update [--check] [--yes]\n\nOptions:\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *says {
		fmt.Println("knock-server", version.Knock)
		return nil
	}
	if flag.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flag.Arg(0))
	}
	if !*takeOver && !trust.ValidAddr(*advertise) {
		return fmt.Errorf("--advertise is required, for example --advertise vpn.example.com:8443")
	}
	// Without a port the system would choose one, which no device knows.
	if _, port, err := net.SplitHostPort(*listen); err != nil || port == "" {
		return fmt.Errorf("--listen needs a port, for example --listen :8443")
	}
	if err := os.MkdirAll(*data, 0o700); err != nil {
		return err
	}
	s, err := server.Open(server.Config{Path: filepath.Join(*data, "server.db"), TakeOver: *takeOver})
	if err != nil {
		return err
	}
	defer s.Close()
	if *takeOver {
		fmt.Println("This server no longer waits for the others. Start it normally now, then run 'knk server remove' for each one\nthat is lost. Never start those again without deleting their data first.")
		return nil
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	if code, unclaimed := s.ClaimCode(); unclaimed {
		fmt.Printf("This server has no network yet. On your own computer, run 'knk create -' and paste this link.\nTo add the server to a network you have, run 'knk server add -' instead.\nTo bring back a network that has lost its servers, run 'knk server restore -' instead.\n\n  %s\n\nKeep it private: whoever uses it first owns the server.\n\n",
			link.Link{Kind: link.Claim, Servers: []trust.Server{{Addr: *advertise, Key: s.Key()}}, Secret: code})
	}
	for _, x := range s.Listed() {
		if x.Key == s.Key() && x.Addr != *advertise {
			slog.Warn("devices and other servers use the address in the network's list, not the one given here", "list", x.Addr, "advertise", *advertise)
		}
	}
	// STUN uses the UDP port with the same number, so there is one port to open.
	pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(ln.Addr().(*net.TCPAddr).AddrPort()))
	if err != nil {
		return err
	}
	slog.Info("listening", "addr", ln.Addr(), "advertise", *advertise)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if os.Getenv("NOTIFY_SOCKET") != "" {
		if err := tell("READY=1"); err != nil {
			slog.Warn("telling systemd that this server answers", "err", err)
		}
		go report(ctx, s)
	}
	go server.ServeSTUN(ctx, pc)
	return s.Serve(ctx, ln)
}
