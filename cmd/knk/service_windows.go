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
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/HenryCooper86/knock-knock/internal/netif"
	"github.com/HenryCooper86/knock-knock/internal/winacl"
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
	fs.BoolVar(&o.Relay, "relay", false, "")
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
	if strings.EqualFold(filepath.Clean(self), filepath.Clean(h.bin)) {
		return nil // Windows does not tell capitals apart in a path
	}
	dir := filepath.Dir(h.bin)
	if err := winacl.Mkdir(dir, winacl.Admins+winacl.Readers); err != nil && !errors.Is(err, os.ErrExist) {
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
	return h.swapIn(out.Name())
}

// swapIn puts a program that is in the same folder in the service's place. One
// that runs cannot be written over, but it can be given another name: the
// dashboard may be running from this very file.
func (h serviceHost) swapIn(program string) (err error) {
	old, moved := h.bin+".old", false
	os.Remove(old)
	for range 20 {
		if err = os.Rename(program, h.bin); err == nil {
			return nil
		}
		if os.Rename(h.bin, old) == nil {
			moved = true
			continue
		}
		time.Sleep(250 * time.Millisecond)
	}
	if moved {
		os.Rename(old, h.bin)
	}
	return fmt.Errorf("replacing %s: %w", h.bin, err)
}

func (h serviceHost) install(ctx context.Context, self string, o upOptions, check func(string) error) (err error) {
	if err := o.check(); err != nil {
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
	s, oerr := m.OpenService(h.name)
	if oerr == nil {
		defer s.Close()
		was, cerr := s.Config() // not err, which says below how this ended
		if cerr != nil {
			return cerr
		}
		// One that is running holds the status socket and the network
		// interface. While it is being replaced Windows must not start
		// it either, as it would a moment after it failed.
		off := was
		off.StartType = mgr.StartDisabled
		if err := s.UpdateConfig(off); err != nil {
			return err
		}
		h.stop(ctx)
		defer func() {
			if err != nil {
				// What was there runs again, as it was.
				s.UpdateConfig(was)
				s.Start()
			}
		}()
	}
	if err := h.place(self); err != nil {
		return err
	}
	if err := check(h.bin); err != nil {
		return err
	}
	if oerr == nil {
		// CreateService writes the command the same way.
		c, err := s.Config()
		if err != nil {
			return err
		}
		c.StartType, c.DisplayName, c.Description, c.Dependencies = want.StartType, want.DisplayName, want.Description, want.Dependencies
		c.BinaryPathName = windows.ComposeCommandLine(append([]string{h.bin}, o.args()...))
		if err := s.UpdateConfig(c); err != nil {
			return err
		}
	} else {
		if s, err = m.CreateService(h.name, h.bin, want, o.args()...); err != nil {
			return err
		}
		defer s.Close()
	}
	// Start it again five seconds after it stops, however it stopped.
	again := []mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}}
	if err := s.SetRecoveryActions(again, 60); err != nil {
		return err
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return err
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return nil
}

// stopped says whether somebody stopped the service. One that failed is not
// running either, but Windows starts it again a few seconds later.
func (h serviceHost) stopped() bool {
	s, err := h.open(windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	defer s.Close()
	st, err := s.Query()
	return err == nil && st.State == svc.Stopped && (st.Win32ExitCode == 0 || st.Win32ExitCode == uint32(windows.ERROR_SERVICE_NEVER_STARTED))
}

// alone does nothing: no program here ends with the terminal of another.
func alone(*exec.Cmd) {}

// restart ends the service the hard way. Windows starts one that ended like
// that again by itself, as it was told to when the service was installed. So it
// also happens if this program is gone by then, as when the terminal it runs in
// came through the network.
func (h serviceHost) restart(ctx context.Context) error {
	s, err := h.open(windows.SERVICE_QUERY_STATUS | windows.SERVICE_START)
	if err != nil {
		return err
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State != svc.Stopped && (st.ProcessId == 0 || kill(st.ProcessId) != nil) {
		h.stop(ctx)
	}
	// There is no need to wait until Windows does it.
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		if err = s.Start(); err == nil || errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return nil
		}
		if time.Now().After(end) {
			return err
		}
	}
}

// kill ends a process and waits until it has ended.
func kill(pid uint32) error {
	// Administrators may end what runs as the system, once they say that they
	// want to use that right.
	var token windows.Token
	if windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token) == nil {
		defer token.Close()
		use := windows.Tokenprivileges{PrivilegeCount: 1}
		use.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
		if windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeDebugPrivilege"), &use.Privileges[0].Luid) == nil {
			windows.AdjustTokenPrivileges(token, false, &use, 0, nil, nil)
		}
	}
	p, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(p)
	if err := windows.TerminateProcess(p, 1); err != nil {
		return err
	}
	_, err = windows.WaitForSingleObject(p, 10_000)
	return err
}

// saysWhy is where to read what the service said.
func (h serviceHost) saysWhy() string {
	return "see " + filepath.Join(string(stateDir()), serviceLog)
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
	if err := s.Delete(); err != nil {
		return err
	}
	// One that was stopped the hard way left its firewall and DNS rules.
	return netif.Unconfigure()
}

// serviceLog is where the service writes what it says: Windows gives a
// service nowhere to print.
const serviceLog = "knock.log"

// runService runs a command the way Windows wants a service to run: it says
// when it has started, and stops when it is told to.
func runService(name string, argv []string) error {
	log.SetOutput(&logFile{name: filepath.Join(string(stateDir()), serviceLog)})
	return svc.Run(theHost().name, &service{name: name, argv: argv})
}

// logFile is a file that starts again when it has grown large. The one from
// before is kept, and no more.
type logFile struct {
	name string
	mu   sync.Mutex
	f    *os.File
	size int64
}

const logLimit = 4 << 20

func (l *logFile) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil && l.size+int64(len(b)) > logLimit {
		l.f.Close()
		l.f = nil
		os.Remove(l.name + ".old")
		os.Rename(l.name, l.name+".old")
	}
	if l.f == nil {
		f, err := os.OpenFile(l.name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return 0, err
		}
		l.f, l.size = f, 0
		if fi, err := f.Stat(); err == nil {
			l.size = fi.Size()
		}
	}
	n, err := l.f.Write(b)
	l.size += int64(n)
	return n, err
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
