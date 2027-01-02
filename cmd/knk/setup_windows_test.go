package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/pwsh"
	"github.com/HenryCooper86/knock-knock/internal/winacl"
)

// private always holds on Windows, where a file has no mode: it is as
// private as the folder it is in, which other tests look at.
func private(os.FileMode) bool { return true }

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
		{"service remove", "knk service remove"},
		{"service install --port 41820 --join-file C:\\x\\link --name laptop --operator S-1-5-21-1-2-3-1001 --progress C:\\x\\progress",
			"knk join - --name laptop (and paste the link), then: knk service install --port 41820"},
		{"history save --page C:\\x\\history.json", "knk history save history.json (then choose that file in the page)"},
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
	if _, err := secretFrom(`\\somewhere.example\share\key`, false); err == nil || !strings.Contains(err.Error(), "disk of this computer") {
		t.Errorf("asked another computer for a key: %v", err)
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

// Starting a device opens the folder of the status socket to the user who
// enrolled it, and to nobody else.
func TestPrepareHost(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KNOCK_STATE_DIR", dir)
	was := socketPath
	socketPath = filepath.Join(dir, "run", "knock.sock")
	t.Cleanup(func() { socketPath = was })
	if err := prepareHost(); err == nil || !strings.Contains(err.Error(), "not joined") {
		t.Fatalf("on a computer that never joined: %v", err)
	}
	if err := stateDir().Save("identity.json", node.NewIdentity()); err != nil {
		t.Fatal(err)
	}
	if _, err := operatorID("somebody"); err == nil {
		t.Error("took a user that Windows does not write that way")
	}
	if uid, err := operatorID(me()); err != nil || uid != -1 {
		t.Fatalf("checking the user: %d %v", uid, err)
	}
	if err := noteOperator(me()); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second start finds the folders there
		if err := closeState(); err != nil {
			t.Fatal(err)
		}
		if err := prepareHost(); err != nil {
			t.Fatal(err)
		}
	}
	if err := winacl.Ours(filepath.Dir(socketPath)); err != nil {
		t.Error(err)
	}
	// The socket works in that folder.
	ln, err := node.ListenStatus(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	var who string
	if err := stateDir().Load(fileOperator, &who); err != nil || who != me() {
		t.Errorf("the user who may see the status: %q (%v)", who, err)
	}
	// A link in the place of the folder is refused, wherever it leads.
	link := filepath.Join(t.TempDir(), "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, dir).CombinedOutput(); err != nil {
		t.Fatalf("making a link: %v %s", err, out)
	}
	t.Setenv("KNOCK_STATE_DIR", link)
	if err := closeState(); err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("used a link in place of the folder: %v", err)
	}
	if _, err := stateDir().LoadIdentity(); err == nil {
		t.Error("read the keys through a link")
	}
}

// The service's log starts again when it is large, and keeps one from before.
func TestLogFile(t *testing.T) {
	l := &logFile{name: filepath.Join(t.TempDir(), "knock.log")}
	line := []byte(strings.Repeat("x", 1<<20))
	for range 9 {
		if _, err := l.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	l.f.Close()
	now, _ := os.Stat(l.name)
	old, _ := os.Stat(l.name + ".old")
	if now == nil || old == nil || now.Size() > logLimit || old.Size() > logLimit {
		t.Fatalf("the log is %v and the one before %v", now, old)
	}
}

// A folder for files that go to the administrator's side is this user's
// alone, wherever the system keeps such folders.
func TestScratchDir(t *testing.T) {
	dir, err := scratchDir("knock-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "link"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := pwsh.Run(t.Context(), `$a = Get-Acl $env:KNOCK_TEST_DIR
Write-Output ($a.AreAccessRulesProtected.ToString() + ' ' + (($a.Access | ForEach-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }) -join ','))`, "KNOCK_TEST_DIR="+dir)
	if err != nil {
		t.Fatal(err)
	}
	protected, who, _ := strings.Cut(out, " ")
	for _, sid := range strings.Split(who, ",") {
		if sid != "S-1-5-18" && sid != "S-1-5-32-544" && sid != me() {
			t.Errorf("the folder lets in %s: %s", sid, out)
		}
	}
	if protected != "True" {
		t.Errorf("the folder takes permissions from the one around it: %s", out)
	}
}
