package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"knock-knock/internal/winacl"
)

// serviceHost is where the service lives on this system. Tests give it a
// name and a folder of their own.
type serviceHost struct {
	name string // what Windows calls the service
	bin  string // the copy of this program that Windows runs
}

var theHost = func() serviceHost {
	return serviceHost{name: "knock", bin: filepath.Join(programFiles, "knock-knock", "knock.exe")}
}

// open finds the service with no more rights than access asks for. Anyone
// may read how a service is set up; only an administrator may change it.
func (h serviceHost) open(access uint32) (*mgr.Service, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(manager)
	name, err := windows.UTF16PtrFromString(h.name)
	if err != nil {
		return nil, err
	}
	handle, err := windows.OpenService(manager, name, access)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: h.name, Handle: handle}, nil
}

// installed says whether the service is installed here, and with which
// choices.
func (h serviceHost) installed() (upOptions, bool) {
	s, err := h.open(windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return upOptions{}, false
	}
	defer s.Close()
	c, err := s.Config()
	if err != nil {
		return upOptions{}, false
	}
	return optionsOf(c.BinaryPathName), true
}

// optionsOf reads the choices out of the command that Windows runs.
func optionsOf(command string) upOptions {
	var o upOptions
	args, err := windows.DecomposeCommandLine(command)
	if err != nil || len(args) < 2 {
		return o
	}
	fs := flag.NewFlagSet("", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&o.Router, "router", false, "")
	fs.BoolVar(&o.ExitNode, "exit-node", false, "")
	fs.StringVar(&o.UseExit, "use-exit", "", "")
	fs.IntVar(&o.Port, "port", 0, "")
	fs.Parse(args[2:]) // after the program and "up"
	return o
}

// rootOnly refuses a path that someone other than an administrator could
// replace. Windows runs what is there as the system, every time it starts.
func rootOnly(path string) error {
	dir := filepath.Dir(path)
	for _, p := range []string{dir, filepath.Dir(dir)} {
		if err := winacl.Ours(p); err != nil {
			return fmt.Errorf("a service must not run a program from there: %w", err)
		}
	}
	return nil
}

// place copies this program to where the service runs it from: a folder that
// only administrators can change, so that nothing short of one can change
// what runs as the system.
func (h serviceHost) place(self string) error {
	if self == h.bin {
		return nil
	}
	dir := filepath.Dir(h.bin)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := winacl.Ours(dir); err != nil {
		return err
	}
	if err := winacl.Set(dir, winacl.Admins+winacl.Readers); err != nil {
		return err
	}
	in, err := os.Open(self)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.CreateTemp(dir, ".knock-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	_, err = io.Copy(out, in)
	if err = errors.Join(err, out.Sync(), out.Close()); err != nil {
		return err
	}
	// Windows lets go of a program that just stopped a moment later.
	for range 40 {
		if err = os.Rename(out.Name(), h.bin); err == nil {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("replacing %s, which may still be running: %w", h.bin, err)
}

func (h serviceHost) install(ctx context.Context, self string, o upOptions, check func(string) error) error {
	if err := o.check(); err != nil {
		return err
	}
	// One that is running holds the status socket, the network interface
	// and its own file, which is about to be replaced.
	h.stop(ctx)
	if err := h.place(self); err != nil {
		return err
	}
	if err := check(h.bin); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	want := mgr.Config{
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
		DisplayName:  "knock-knock",
		Description:  "This device's place in a private network.",
		Dependencies: []string{"Nsi", "Tcpip"},
	}
	s, err := m.OpenService(h.name)
	if err == nil {
		// CreateService writes the command the same way.
		c, cerr := s.Config()
		if cerr != nil {
			s.Close()
			return cerr
		}
		c.StartType, c.DisplayName, c.Description, c.Dependencies = want.StartType, want.DisplayName, want.Description, want.Dependencies
		c.BinaryPathName = windows.ComposeCommandLine(append([]string{h.bin}, o.args()...))
		if err := s.UpdateConfig(c); err != nil {
			s.Close()
			return err
		}
	} else if s, err = m.CreateService(h.name, h.bin, want, o.args()...); err != nil {
		return err
	}
	defer s.Close()
	// Start it again five seconds after it stops, however it stopped.
	again := []mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}}
	if err := s.SetRecoveryActions(again, 60); err != nil {
		return err
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return err
	}
	return s.Start()
}

// stop ends the service if it runs, and waits until it has. That it did not
// run is not a failure.
func (h serviceHost) stop(ctx context.Context) {
	s, err := h.open(windows.SERVICE_STOP | windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return
	}
	defer s.Close()
	s.Control(svc.Stop)
	for range 120 {
		if st, err := s.Query(); err != nil || st.State == svc.Stopped {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// remove stops the service and takes it away. The device stays a member of
// the network: its keys are not touched.
func (h serviceHost) remove(ctx context.Context) error {
	s, err := h.open(windows.DELETE)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return errors.New("there is no knock service on this computer")
	}
	if err != nil {
		return err
	}
	defer s.Close()
	h.stop(ctx)
	return s.Delete()
}

// serviceLog is where the service writes what it says: Windows gives a
// service nowhere to print.
const serviceLog = "knock.log"

// runService runs a command the way Windows wants a service to run: it says
// when it has started, and stops when it is told to.
func runService(name string, argv []string) error {
	file := filepath.Join(string(stateDir()), serviceLog)
	// One file from before is kept, and no more.
	if fi, err := os.Stat(file); err == nil && fi.Size() > 4<<20 {
		os.Rename(file, file+".old")
	}
	if f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		defer f.Close()
		os.Stdout, os.Stderr = f, f
		log.SetOutput(f)
	}
	return svc.Run(theHost().name, &service{name: name, argv: argv})
}

type service struct {
	name string
	argv []string
}

func (s *service) Execute(_ []string, asks <-chan svc.ChangeRequest, says chan<- svc.Status) (specific bool, code uint32) {
	says <- svc.Status{State: svc.StartPending}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- dispatch(ctx, s.name, s.argv) }()
	says <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err == nil {
				return false, 0
			}
			// Windows starts it again, as it was told to when the
			// service was installed.
			slog.Error("stopped", "err", err)
			return true, 1
		case ask := <-asks:
			switch ask.Cmd {
			case svc.Interrogate:
				says <- ask.CurrentStatus
			case svc.Stop, svc.Shutdown:
				says <- svc.Status{State: svc.StopPending, WaitHint: 20000}
				stop()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}
