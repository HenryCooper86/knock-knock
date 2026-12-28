package winacl

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Admins gives the system and the administrators everything, in a folder and
// in all that is ever made inside it. Every list of permissions starts so.
const Admins = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// Readers lets every user of the computer read and run what is in a folder,
// and change nothing.
const Readers = "(A;OICI;0x1200a9;;;BU)"

// Elevated says whether this program runs as an administrator, with the
// rights of one.
func Elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// Me is the user this program runs as, the way Windows writes a user: S-1-5-…
func Me() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// Valid says whether sid is written the way Windows writes a user.
func Valid(sid string) bool {
	s, err := windows.StringToSid(sid)
	return err == nil && s.IsValid()
}

// All gives one user everything in a folder and in all that is made in it.
func All(sid string) string { return "(A;OICI;FA;;;" + sid + ")" }

// Use lets one user look into a folder, and read and write the files in it,
// but not make, replace or remove any.
func Use(sid string) string { return "(A;;0x1200a9;;;" + sid + ")(A;OIIO;0x12019f;;;" + sid + ")" }

// privately is who may use a private folder at path: the system and the
// administrators. Inside this user's own folder the user keeps their place:
// what is there is theirs, also when they made it from a terminal opened as
// administrator.
func privately(path string) (string, error) {
	if !atHome(path) {
		return Admins, nil
	}
	me, err := Me()
	return Admins + All(me), err
}

// Private closes a folder to everyone but the system and the administrators.
func Private(dir string) error {
	who, err := privately(dir)
	if err != nil {
		return err
	}
	return Set(dir, who)
}

// MkdirPrivate makes a folder that is closed to everyone but the system and
// the administrators from its first moment, and the folders above it as far
// as they are missing. One that is there already is used if it is this
// program's to use.
func MkdirPrivate(dir string) error {
	who, err := privately(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	if err := Mkdir(dir, who); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return Ours(dir)
}

// Long writes a path out in full. Windows also knows folders by a short
// name, such as RUNNER~1, and two ways of writing one path do not compare.
func Long(path string) string {
	from, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return path
	}
	buf := make([]uint16, 1024)
	n, err := windows.GetLongPathName(from, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return path
	}
	return windows.UTF16ToString(buf[:n])
}

// describe writes entries as a full list of permissions that takes nothing
// from the folder around it. As an administrator it also names the
// administrators as the owner, since an owner may always change permissions.
// A program without those rights keeps its own user in the list, or it would
// lock itself out.
func describe(entries string) (sd *windows.SECURITY_DESCRIPTOR, owned bool, err error) {
	text := "D:P" + entries
	if owned = Elevated(); owned {
		text = "O:BA" + text
	} else {
		me, err := Me()
		if err != nil {
			return nil, false, err
		}
		text += All(me)
	}
	if sd, err = windows.SecurityDescriptorFromString(text); err != nil {
		return nil, false, fmt.Errorf("permissions %q: %w", text, err)
	}
	return sd, owned, nil
}

// Mkdir makes a folder that has entries as its permissions from the first
// moment. A folder that is made and closed afterwards is open in between,
// long enough for someone to put a file of their own into it. It fails if
// anything is there already.
func Mkdir(path, entries string) error {
	sd, _, err := describe(entries)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := windows.CreateDirectory(name, &sa); err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return nil
}

// MkdirTemp makes a new folder for this user alone, where the system keeps
// what is not meant to stay.
func MkdirTemp(prefix string) (string, error) {
	me, err := Me()
	if err != nil {
		return "", err
	}
	for range 100 {
		var b [8]byte
		rand.Read(b[:])
		dir := filepath.Join(os.TempDir(), prefix+hex.EncodeToString(b[:]))
		if err := Mkdir(dir, Admins+All(me)); !errors.Is(err, os.ErrExist) {
			return dir, err
		}
	}
	return "", errors.New("no free name for a folder was found")
}

// folder opens a folder itself. Where a link to another folder was put in
// its place, the link is what is opened, and it is refused: its permissions
// say nothing about where it leads.
func folder(path string, access uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return 0, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%s is not a folder of its own but a link or a file, so knock will not keep anything there; have an administrator remove it", path)
	}
	return h, nil
}

// Set replaces the permissions of a folder with entries, also for what is
// in it already, and takes none from the folder around it.
func Set(path, entries string) error {
	sd, owned, err := describe(entries)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	what := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	access := uint32(windows.READ_CONTROL | windows.WRITE_DAC)
	var owner *windows.SID
	if owned {
		if owner, _, err = sd.Owner(); err != nil {
			return err
		}
		what |= windows.OWNER_SECURITY_INFORMATION
		access |= windows.WRITE_OWNER
	}
	h, err := folder(path, access)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, what, owner, nil, dacl, nil); err != nil {
		return fmt.Errorf("setting who may use %s: %w", path, err)
	}
	return nil
}

// Ours refuses a folder that belongs to someone who is neither the system
// nor an administrator. Whoever owns it can change who may read and write
// it, at any time. A folder that every user may make folders in, as the one
// for program data is, can hold one that somebody made first, to be handed a
// device's keys.
//
// The user this program runs as counts where that says nothing more: without
// an administrator's rights, or inside that user's own folder.
func Ours(path string) error {
	h, err := folder(path, windows.READ_CONTROL)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if trusted(owner) {
		return nil
	}
	if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && owner.Equals(u.User.Sid) && (!Elevated() || atHome(path)) {
		return nil
	}
	return fmt.Errorf("%s belongs to a user who is not an administrator (%s), so knock will not keep anything there; have an administrator remove it", path, owner)
}

// atHome says whether path is inside the own folder of the user this
// program runs as.
func atHome(path string) bool {
	home, err := windows.KnownFolderPath(windows.FOLDERID_Profile, windows.KF_FLAG_DEFAULT)
	if err != nil || home == "" {
		return false
	}
	rel, err := filepath.Rel(Long(home), Long(path))
	return err == nil && filepath.IsLocal(rel)
}

// Admin says whether the open file belongs to the system or the
// administrators.
func Admin(h windows.Handle) bool {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	return err == nil && trusted(owner)
}

// The service that installs Windows itself, which owns much of what is in
// the folder for programs.
const installer = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

func trusted(owner *windows.SID) bool {
	if owner == nil {
		return false
	}
	return owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.String() == installer
}
