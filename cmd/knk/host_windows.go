package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/HenryCooper86/knock-knock/internal/pwsh"
	"github.com/HenryCooper86/knock-knock/internal/winacl"
)

// here writes what knock says the way it is typed on this system: Windows
// has no sudo, and a terminal that was opened as administrator instead.
func here(text string) string { return strings.ReplaceAll(text, "sudo knk", "knk") }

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
		return fmt.Errorf("this changes system networking; open a terminal as administrator and run 'knk %s' there", cmd)
	}
	return closeState()
}

// closeState closes the folder with the device's keys, if there is one, to
// everyone but the system and the administrators, whatever it let in before.
// One that somebody else made, or a link in its place, is refused.
func closeState() error {
	dir := string(stateDir())
	if _, err := os.Lstat(dir); err != nil {
		return nil
	}
	if err := winacl.Ours(dir); err != nil {
		return err
	}
	return winacl.Private(dir)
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

// giveToInvoker does nothing: a file belongs to who made it, also in a terminal
// that was opened as administrator.
func giveToInvoker(*os.File) error { return nil }

// operatorID checks the user who may see this device's status. The device's
// own record has room for a user id only, which Windows does not have, so
// nobody is named in the record and noteOperator keeps the user beside it.
func operatorID(user string) (int, error) {
	if user != "" && !winacl.Valid(user) {
		return -1, errors.New("--operator takes a user the way Windows writes one, such as S-1-5-21-…")
	}
	return -1, nil
}

// noteOperator keeps the user who may see this device's status, once the
// device has joined.
func noteOperator(user string) error {
	if user == "" || !winacl.Valid(user) {
		return nil
	}
	return stateDir().Save(fileOperator, user)
}

// scratchDir makes a new folder for this user alone, for files that are
// handed to the administrator's side. The folder for such things is not
// private on every computer, and a file's mode means nothing here.
func scratchDir(prefix string) (string, error) { return winacl.MkdirTemp(prefix) }

// prepareHost gets this computer ready for 'knk up': the folder of the
// status socket lets in the system, the administrators and the user who
// enrolled the device, and nobody else. needRoot has closed the folder with
// the keys already.
func prepareHost() error {
	if _, err := stateDir().LoadIdentity(); err != nil {
		return errors.New("this computer has not joined a network yet; join with a link first ('knk join -', or Connect this computer in the dashboard)")
	}
	// The socket has one place, wherever the keys are.
	home := filepath.Dir(filepath.Dir(socketPath))
	if err := winacl.MkdirPrivate(home); err != nil {
		return err
	}
	run := filepath.Dir(socketPath)
	who := winacl.Admins
	var operator string
	if stateDir().Load(fileOperator, &operator) == nil && winacl.Valid(operator) {
		who += winacl.Use(operator)
	}
	if err := winacl.Mkdir(run, who); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := winacl.Ours(run); err != nil {
		return err
	}
	return winacl.Set(run, who)
}

// openSecret opens a file that a user made for the administrator to read. A
// link put in its place is opened itself, and not what it leads to. The file
// is on a disk of this computer: asking another computer for it would show
// that computer who the administrator is.
func openSecret(file string) (*os.File, error) {
	vol := filepath.VolumeName(file)
	if len(vol) != 2 || vol[1] != ':' || !filepath.IsAbs(file) {
		return nil, errors.New("it is not on a disk of this computer")
	}
	root, err := windows.UTF16PtrFromString(vol + `\`)
	if err != nil {
		return nil, err
	}
	if kind := windows.GetDriveType(root); kind != windows.DRIVE_FIXED && kind != windows.DRIVE_REMOVABLE && kind != windows.DRIVE_RAMDISK {
		return nil, errors.New("it is not on a disk of this computer")
	}
	p, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.READ_CONTROL|windows.DELETE, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: file, Err: err}
	}
	return os.NewFile(uintptr(h), file), nil
}

// removeSecret deletes the open file with a key in it: this very file, and
// not whatever has its name by now.
func removeSecret(f *os.File, _ string) {
	gone := struct{ delete byte }{1}
	windows.SetFileInformationByHandle(windows.Handle(f.Fd()), windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&gone)), uint32(unsafe.Sizeof(gone)))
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
