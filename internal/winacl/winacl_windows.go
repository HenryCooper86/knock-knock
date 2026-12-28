package winacl

import (
	"fmt"
	"path/filepath"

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

// Private closes a folder to everyone but the system and the administrators.
// Inside this user's own folder the user keeps their place: what is there is
// theirs, also when they made it from a terminal opened as administrator.
func Private(dir string) error {
	who := Admins
	home, err := windows.KnownFolderPath(windows.FOLDERID_Profile, windows.KF_FLAG_DEFAULT)
	if rel, rerr := filepath.Rel(long(home), long(dir)); err == nil && home != "" && rerr == nil && filepath.IsLocal(rel) {
		me, err := Me()
		if err != nil {
			return err
		}
		who += All(me)
	}
	return Set(dir, who)
}

// long writes a path out in full. Windows also knows folders by a short
// name, such as RUNNER~1, and two ways of writing one path do not compare.
func long(path string) string {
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

// Set replaces the permissions of a file or folder with entries, and takes
// none from the folder around it. As an administrator it also makes the
// administrators the owner, since an owner may always change permissions.
// A program without those rights keeps its own user in the list, or it would
// lock itself out.
func Set(path, entries string) error {
	what := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	text := "D:P" + entries
	if Elevated() {
		what |= windows.OWNER_SECURITY_INFORMATION
		text = "O:BA" + text
	} else {
		me, err := Me()
		if err != nil {
			return err
		}
		text += All(me)
	}
	sd, err := windows.SecurityDescriptorFromString(text)
	if err != nil {
		return fmt.Errorf("permissions %q: %w", text, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if what&windows.OWNER_SECURITY_INFORMATION == 0 {
		owner = nil
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, what, owner, nil, dacl, nil); err != nil {
		return fmt.Errorf("setting who may use %s: %w", path, err)
	}
	return nil
}

// Ours refuses a file or folder that belongs to someone who is neither the
// system, nor an administrator, nor the user this program runs as. Whoever
// owns it can change who may read and write it, at any time. A folder that
// every user may make folders in, as the one for program data is, can hold
// one that somebody made first, to be handed a device's keys.
func Ours(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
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
	if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && owner.Equals(u.User.Sid) {
		return nil
	}
	return fmt.Errorf("%s belongs to a user who is not an administrator (%s), so knock will not keep anything there; have an administrator remove it", path, owner)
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
