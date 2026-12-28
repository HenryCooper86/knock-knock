package winacl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestSet(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	me, err := Me()
	if err != nil || !Valid(me) || Valid("somebody") || Valid("") {
		t.Fatalf("this user is %q (%v)", me, err)
	}
	// Windows writes some users by a short name of two letters.
	short := me
	if sd, err := windows.SecurityDescriptorFromString("O:" + me); err == nil {
		short = strings.TrimPrefix(sd.String(), "O:")
	}
	if err := Set(dir, Admins+Use(me)); err != nil {
		t.Fatal(err)
	}
	if err := Ours(dir); err != nil {
		t.Error(err)
	}
	// A file made afterwards takes the folder's permissions and nothing
	// from further up: nobody but the three named here.
	file := filepath.Join(dir, "key")
	if err := os.WriteFile(file, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, file} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		text := sd.String()
		for _, part := range strings.Split(strings.Trim(text[strings.Index(text, "(")+1:], ")"), ")(") {
			f := strings.Split(part, ";")
			if who := f[len(f)-1]; who != "SY" && who != "BA" && who != me && who != short {
				t.Errorf("%s lets in %s: %s", p, who, text)
			}
		}
		if p == dir && !strings.Contains(text, "D:P") {
			t.Errorf("%s still takes permissions from the folder around it: %s", p, text)
		}
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != "secret" {
		t.Errorf("this program locked itself out: %v", err)
	}
	// A folder of this user's own stays theirs, whoever else is shut out.
	own := filepath.Join(t.TempDir(), "admin")
	if err := os.Mkdir(own, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Private(own); err != nil {
		t.Fatal(err)
	}
	if sd, err := windows.GetNamedSecurityInfo(own, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION); err != nil || (!strings.Contains(sd.String(), ";"+me+")") && !strings.Contains(sd.String(), ";"+short+")")) {
		t.Errorf("a folder of this user's own no longer names them: %v %v", sd, err)
	}
	if err := Ours(filepath.Join(dir, "missing")); !os.IsNotExist(err) {
		t.Errorf("a folder that is not there: %v", err)
	}
}
