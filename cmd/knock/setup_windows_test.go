package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"knock-knock/internal/node"
	"knock-knock/internal/pwsh"
	"knock-knock/internal/winacl"
)

// noService is a computer where no knock service was installed.
func noService(*testing.T) serviceHost {
	return serviceHost{name: "knock-test-not-installed", bin: `C:\nowhere\knock.exe`}
}

func TestNoServiceInstalled(t *testing.T) {
	if o, ok := noService(t).installed(); ok {
		t.Fatalf("a service that was never installed: %+v", o)
	}
	if err := noService(t).remove(t.Context()); err == nil {
		t.Fatal("removed nothing, and said nothing")
	}
}

func TestServiceOptions(t *testing.T) {
	for command, want := range map[string]upOptions{
		`"C:\Program Files\knock-knock\knock.exe" up`:              {},
		`"C:\Program Files\knock-knock\knock.exe" up --port 41999`: {Port: 41999},
		`C:\knock.exe up --use-exit home --port 7`:                 {UseExit: "home", Port: 7},
		`C:\knock.exe`: {},
	} {
		if got := optionsOf(command); got != want {
			t.Errorf("%s: read %+v, want %+v", command, got, want)
		}
	}
}

// The scripts that show a window or make a shortcut are only run by hand.
// That they are written correctly can be checked here.
func TestScriptsAreWellFormed(t *testing.T) {
	for name, script := range map[string]string{"window": windowsWindow, "shortcut": windowsShortcut} {
		if err := pwsh.Parse(t.Context(), script); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestShortcut(t *testing.T) {
	home := t.TempDir()
	t.Setenv("KNOCK_SHORTCUT_DIR", home)
	d := &dash{host: "127.0.0.1:1", token: "TOKEN"}
	code, body := raw(d, "shortcut", m{})
	var made struct{ File string }
	if json.Unmarshal([]byte(body), &made); code != 200 || !strings.HasPrefix(made.File, home) {
		t.Fatalf("shortcut: %d %s", code, body)
	}
	got, err := pwsh.Run(t.Context(), `$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:KNOCK_TEST_FILE)
Write-Output ($s.TargetPath + '|' + $s.Arguments + '|' + $s.IconLocation)`, "KNOCK_TEST_FILE="+made.File)
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	self, _ = filepath.EvalSymlinks(self)
	part := strings.Split(got, "|")
	if len(part) != 3 || !strings.EqualFold(part[0], self) || part[1] != "dashboard --idle "+shortcutIdle || !strings.HasSuffix(part[2], "knock.ico,0") {
		t.Fatalf("the shortcut runs %q, want %q", got, self)
	}
	// Making it again replaces it.
	if code, body := raw(d, "shortcut", m{}); code != 200 {
		t.Fatalf("again: %s", body)
	}
}

func TestCommandByHand(t *testing.T) {
	for _, c := range []struct{ args, want string }{
		{"service remove", "knock service remove"},
		{"service install --port 41820 --join-file C:\\x\\link --name laptop --operator S-1-5-21-1-2-3-1001 --progress C:\\x\\progress",
			"knock join - --name laptop (and paste the link), then: knock service install --port 41820"},
	} {
		if got := byHand(strings.Fields(c.args)); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.args, got, c.want)
		}
	}
	if err := needRoot("up"); elevated() != (err == nil) {
		t.Errorf("as an administrator: %v, and it says %v", elevated(), err)
	}
}

// A key comes in a file that the dashboard made. Anything else in its place
// is refused, and never followed to another file.
func TestSecretFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "key")
	if err := os.WriteFile(file, []byte(" the key\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := secretFrom(file, false); err != nil || got != "the key" {
		t.Fatalf("read %q (%v)", got, err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("the file with the key is still there")
	}
	target := filepath.Join(dir, "not-yours")
	if err := os.WriteFile(target, []byte("someone else's"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, file); err == nil { // only some users may make links
		if got, err := secretFrom(file, false); err == nil {
			t.Errorf("followed a link, and read %q", got)
		}
		os.Remove(file)
	}
	if err := os.Link(target, file); err == nil {
		if got, err := secretFrom(file, false); err == nil {
			t.Errorf("read a file with a second name: %q", got)
		}
	}
}

// The window that asks an administrator is filled in by hand, field by
// field, in the order and sizes that Windows expects.
func TestElevationRequest(t *testing.T) {
	if size := unsafe.Sizeof(shellExecuteInfo{}); size != 112 {
		t.Errorf("the request to Windows is %d bytes, and Windows expects 112", size)
	}
	if err := runElevated(t.Context(), []string{"only-a-file"}); err == nil {
		t.Error("ran nothing, and said nothing")
	}
}

// Starting a device closes its folder to everyone but the administrators,
// and opens the folder of the status socket to the user who enrolled it.
func TestPrepareHost(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KNOCK_STATE_DIR", dir)
	was := socketPath
	socketPath = filepath.Join(dir, "run", "knock.sock")
	t.Cleanup(func() { socketPath = was })
	if _, err := setOperator("somebody"); err == nil {
		t.Error("took a user that Windows does not write that way")
	}
	if uid, err := setOperator(me()); err != nil || uid != -1 {
		t.Fatalf("noting the user: %d %v", uid, err)
	}
	if err := prepareHost(); err != nil {
		t.Fatal(err)
	}
	if err := winacl.Ours(filepath.Dir(socketPath)); err != nil {
		t.Error(err)
	}
	// The socket works in that folder, and this user may ask.
	ln, err := node.ListenStatus(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	var who string
	if err := stateDir().Load(fileOperator, &who); err != nil || who != me() {
		t.Errorf("the user who may see the status: %q (%v)", who, err)
	}
}
