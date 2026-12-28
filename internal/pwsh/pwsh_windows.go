package pwsh

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// System32 is the folder of the programs that come with Windows. It is asked
// of Windows itself, and not of the environment, which whoever started this
// program wrote.
func System32() string {
	if dir, err := windows.GetSystemDirectory(); err == nil {
		return dir
	}
	return `C:\Windows\System32`
}

// Command makes the command that runs script. The script goes as one encoded
// argument, so that nothing in it is read as an option. Nothing secret may be
// in it: other programs can read arguments. What changes from one run to the
// next goes in the command's environment, where the script finds it as
// $env:NAME, and never into the text of the script.
//
// An error stops the script, and its message goes to standard error.
func Command(ctx context.Context, script string) *exec.Cmd {
	exe := filepath.Join(System32(), "WindowsPowerShell", "v1.0", "powershell.exe")
	// Progress is switched off: PowerShell would write it to standard
	// error, in a form that is not meant for reading.
	script = "$ProgressPreference = 'SilentlyContinue'\n$ErrorActionPreference = 'Stop'\ntry {\n" + script + "\n} catch { [Console]::Error.WriteLine('knock: ' + $_.Exception.Message); exit 1 }\n"
	cmd := exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-OutputFormat", "Text", "-EncodedCommand", encode(script))
	cmd.Env = environment()
	// Without this a console window flashes up when this program has none.
	// Nothing here asks for a hidden window, which would also hide a window
	// that a script shows.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd
}

// loaders start the names of settings that make the machinery under
// PowerShell load code of somebody's choosing.
var loaders = []string{"COR_", "COMPLUS_", "CORECLR_", "DOTNET_"}

// environment is what a script starts with: this program's own, except that
// PowerShell finds its modules in the folder of Windows only, and nothing
// tells it to load other code. The user wrote the environment, and a script
// may run as an administrator.
//
// More than that is not taken out: without the rest, PowerShell takes most
// of half a minute to start.
func environment() []string {
	env := []string{"PSModulePath=" + filepath.Join(System32(), "WindowsPowerShell", "v1.0", "Modules")}
next:
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		name = strings.ToUpper(name)
		if name == "PSMODULEPATH" {
			continue
		}
		for _, l := range loaders {
			if strings.HasPrefix(name, l) {
				continue next
			}
		}
		env = append(env, kv)
	}
	return env
}

// Run runs script and returns what it printed. If it fails, the error is the
// first line of what it said.
func Run(ctx context.Context, script string, env ...string) (string, error) {
	cmd := Command(ctx, script)
	cmd.Env = append(cmd.Env, env...)
	var out, msg bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &msg
	if err := cmd.Run(); err != nil {
		// The script's own line says why. Without one, PowerShell itself
		// failed, and all it said is worth keeping.
		text := strings.TrimSpace(msg.String())
		for line := range strings.Lines(text) {
			if why, ok := strings.CutPrefix(strings.TrimSpace(line), "knock: "); ok {
				return "", errors.New(why)
			}
		}
		if text == "" {
			return "", err
		}
		if len(text) > 600 {
			text = text[:600]
		}
		return "", fmt.Errorf("%w: %s", err, text)
	}
	return strings.TrimSpace(out.String()), nil
}

// Parse reads script without running it, and returns the first thing that is
// wrong with how it is written.
func Parse(ctx context.Context, script string) error {
	_, err := Run(ctx, `$errs = $null
$tokens = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($env:KNOCK_SCRIPT, [ref]$tokens, [ref]$errs)
if ($errs.Count -gt 0) { throw ('line ' + $errs[0].Extent.StartLineNumber + ': ' + $errs[0].Message) }`, "KNOCK_SCRIPT="+script)
	return err
}

// encode writes a script the way -EncodedCommand reads one.
func encode(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 0, 2*len(u))
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	return base64.StdEncoding.EncodeToString(b)
}
