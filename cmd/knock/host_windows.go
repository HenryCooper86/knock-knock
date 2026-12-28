package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"knock-knock/internal/pwsh"
	"knock-knock/internal/winacl"
)

// sudo goes before a command that needs the administrator. Windows has no
// such word: the terminal itself is opened as administrator.
const sudo = ""

// folder asks Windows where one of its folders is. The environment says so
// too, but whoever started this program wrote that.
func folder(id *windows.KNOWNFOLDERID, or string) string {
	if dir, err := windows.KnownFolderPath(id, windows.KF_FLAG_DEFAULT); err == nil && dir != "" {
		return dir
	}
	return or
}

var (
	programData  = folder(windows.FOLDERID_ProgramData, `C:\ProgramData`)
	programFiles = folder(windows.FOLDERID_ProgramFiles, `C:\Program Files`)

	defaultStateDir = filepath.Join(programData, "knock-knock")

	// socketPath is where a running knock answers questions about itself.
	// The folder is its own, because on Windows it is the folder that says
	// who may ask.
	socketPath = filepath.Join(defaultStateDir, "run", "knock.sock")
)

// noFollow would make opening a file fail where a link was put in its place.
// Windows has no such flag; a new file made with O_EXCL follows none anyway.
const noFollow = 0

// elevated says whether this program runs as an administrator, with the
// rights of one.
func elevated() bool { return winacl.Elevated() }

func needRoot(cmd string) error {
	if !elevated() {
		return fmt.Errorf("this changes system networking; open a terminal as administrator and run 'knock %s' there", cmd)
	}
	return nil
}

// me names the user this program runs as, in the form setOperator takes.
func me() string {
	sid, _ := winacl.Me()
	return sid
}

// invoker names the user who started this program. Windows gives an
// administrator's terminal to the same user, or to another who typed their
// password, and does not say which it was.
func invoker() string { return me() }

// fileOperator holds the user who may see this device's status, the way
// Windows writes a user.
const fileOperator = "operator.json"

// setOperator notes the user who may see this device's status. The device's
// own record has room for a user id only, which Windows does not have, so the
// user is kept beside it and nobody is named in the record.
func setOperator(user string) (int, error) {
	if user == "" {
		return -1, nil
	}
	if !winacl.Valid(user) {
		return -1, errors.New("--operator takes a user the way Windows writes one, such as S-1-5-21-…")
	}
	return -1, stateDir().Save(fileOperator, user)
}

// prepareHost gets this computer ready for 'knock up': the folder with the
// device's keys is closed to everyone but the system and the administrators,
// and the folder of the status socket lets in the user who enrolled the
// device besides.
func prepareHost() error {
	dir := string(stateDir())
	if _, err := os.Stat(dir); err != nil {
		return nil // not joined yet, which the caller says better
	}
	if err := winacl.Ours(dir); err != nil {
		return err
	}
	if err := winacl.Set(dir, winacl.Admins); err != nil {
		return err
	}
	run := filepath.Dir(socketPath)
	if err := os.MkdirAll(run, 0o700); err != nil {
		return err
	}
	if err := winacl.Ours(run); err != nil {
		return err
	}
	who := winacl.Admins
	var operator string
	if stateDir().Load(fileOperator, &operator) == nil && winacl.Valid(operator) {
		who += winacl.Use(operator)
	}
	return winacl.Set(run, who)
}

// openSecret opens a file that a user made for the administrator to read. A
// link put in its place is opened itself, and not what it leads to, and the
// file may be deleted while it is open.
func openSecret(file string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: file, Err: err}
	}
	return os.NewFile(uintptr(h), file), nil
}

// foreign says whether a file is not one that a user made for this: a link,
// one with a second name somewhere, or, coming from the dashboard, one that
// belongs to the administrators. A user's file never does, and such a file
// is not the user's to send anywhere.
func foreign(f *os.File, _ os.FileInfo, page bool) bool {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return true
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.NumberOfLinks > 1 {
		return true
	}
	return page && isRoot() && winacl.Admin(windows.Handle(f.Fd()))
}

// ownFile does nothing: a file made in a user's folder is that user's.
func ownFile(*os.File, int) error { return nil }

// opener is the command that shows a file in the browser.
func opener(file string, _ int) []string {
	return []string{filepath.Join(pwsh.System32(), "rundll32.exe"), "url.dll,FileProtocolHandler", file}
}

// start runs the command name. Windows starts this program in two more ways:
// as a service, which has to answer when Windows asks how it is doing, and
// as an administrator for the dashboard, which cannot see what it prints.
func start(ctx context.Context, name string, argv []string) error {
	if name == elevatedCommand {
		return runElevated(ctx, argv)
	}
	if is, err := svc.IsWindowsService(); err == nil && is {
		return runService(name, argv)
	}
	return dispatch(ctx, name, argv)
}
