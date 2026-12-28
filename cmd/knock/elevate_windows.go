package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// elevatedCommand is how this program starts itself as an administrator:
// 'knock run-elevated FILE COMMAND…'. Windows shows nothing of what such a
// program prints to the one that started it, so it writes how the command
// ended into FILE. Nobody types this.
const elevatedCommand = "run-elevated"

// shellExecuteInfo is SHELLEXECUTEINFOW, as it is laid out for a 64-bit
// processor.
type shellExecuteInfo struct {
	size       uint32
	mask       uint32
	window     windows.Handle
	verb       *uint16
	file       *uint16
	parameters *uint16
	directory  *uint16
	show       int32
	instance   windows.Handle
	idList     uintptr
	class      *uint16
	classKey   windows.Handle
	hotKey     uint32
	monitor    windows.Handle
	process    windows.Handle
}

var shellExecuteEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

const (
	keepProcess = 0x00000040 // SEE_MASK_NOCLOSEPROCESS
	noAsync     = 0x00000100 // SEE_MASK_NOASYNC
	noErrorBox  = 0x00000400 // SEE_MASK_FLAG_NO_UI
)

// elevate runs this program, at self, as an administrator. Windows asks in a
// window of its own whether to allow it, or for an administrator's password.
// That window says which program asks; it has no place for why.
func elevate(ctx context.Context, _ string, self string, args []string) error {
	// The answer comes back in a file. It is in a new folder that only this
	// user can reach, and the other side makes the file anew.
	dir, err := os.MkdirTemp("", "knock-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	result := filepath.Join(dir, "result")
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err := windows.UTF16PtrFromString(self)
	if err != nil {
		return err
	}
	params, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{elevatedCommand, result}, args...)))
	if err != nil {
		return err
	}
	info := shellExecuteInfo{mask: keepProcess | noAsync | noErrorBox, verb: verb, file: file, parameters: params, show: windows.SW_HIDE}
	info.size = uint32(unsafe.Sizeof(info))
	if ok, _, err := shellExecuteEx.Call(uintptr(unsafe.Pointer(&info))); ok == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return errDeclined // "No" in the window, or the window was closed
		}
		return errors.New("Windows could not ask for an administrator (" + err.Error() + "). Open a terminal as administrator and run: " + byHand(args))
	}
	if info.process == 0 {
		return errors.New("Windows did not say how the command went. See 'knock status'")
	}
	defer windows.CloseHandle(info.process)
	for {
		event, err := windows.WaitForSingleObject(info.process, 200)
		if err != nil {
			return err
		}
		if event == windows.WAIT_OBJECT_0 {
			break
		}
		// It cannot be stopped from here: it has more rights than this
		// program. It gives up by itself where it waits for someone.
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.process, &code); err != nil {
		return err
	}
	if code == 0 {
		return nil
	}
	said, _ := os.ReadFile(result)
	if text := strings.TrimSpace(string(said)); text != "" {
		return errors.New(text)
	}
	return errors.New("the command failed as administrator, and did not say why. Open a terminal as administrator and run: " + byHand(args))
}

// runElevated is the other side of elevate: it runs a command and writes into
// the file named first why it failed, if it did.
func runElevated(ctx context.Context, argv []string) error {
	if len(argv) < 2 {
		return errors.New("this command is for knock itself")
	}
	if !elevated() {
		return errors.New("this command is for knock itself, and runs as an administrator only")
	}
	err := dispatch(ctx, argv[1], argv[2:])
	if w := new(waiting); errors.As(err, &w) {
		return nil
	}
	if err != nil {
		// The folder belongs to the user who asked, so the file is made
		// anew and never opened where one already is.
		if f, ferr := os.OpenFile(argv[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); ferr == nil {
			f.WriteString(err.Error())
			f.Close()
		}
	}
	return err
}
