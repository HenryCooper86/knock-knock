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

	"knock-knock/internal/link"
	"knock-knock/internal/server"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "knock-server:", err)
		os.Exit(1)
	}
}

func run() error {
	data := flag.String("data", "/var/lib/knock-server", "directory for the server database")
	listen := flag.String("listen", ":8443", "address to listen on")
	advertise := flag.String("advertise", "", "host:port devices use to reach this server (required)")
	flag.Parse()
	if flag.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flag.Arg(0))
	}
	if host, port, err := net.SplitHostPort(*advertise); err != nil || host == "" || port == "" {
		return fmt.Errorf("--advertise is required, for example --advertise vpn.example.com:8443")
	}
	if err := os.MkdirAll(*data, 0o700); err != nil {
		return err
	}
	s, err := server.Open(filepath.Join(*data, "server.db"))
	if err != nil {
		return err
	}
	defer s.Close()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	if code, unclaimed := s.ClaimCode(); unclaimed {
		fmt.Printf("This server has no network yet. On your own computer, run 'knock create -' and paste this link:\n\n  %s\n\nKeep it private: whoever uses it first owns the server.\n\n",
			link.Link{Kind: link.Claim, Addr: *advertise, Server: s.Key(), Secret: code})
	}
	// STUN uses the UDP port with the same number, so there is one port to open.
	pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(ln.Addr().(*net.TCPAddr).AddrPort()))
	if err != nil {
		return err
	}
	slog.Info("listening", "addr", ln.Addr(), "advertise", *advertise)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go server.ServeSTUN(ctx, pc)
	return s.Serve(ctx, ln)
}
