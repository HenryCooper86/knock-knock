package pwsh

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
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
	script = "$ErrorActionPreference = 'Stop'\ntry {\n" + script + "\n} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }\n"
	cmd := exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-OutputFormat", "Text", "-EncodedCommand", encode(script))
	cmd.Env = environment()
	// Without this a console window flashes up when this program has none.
	// Nothing here asks for a hidden window, which would also hide a window
	// that a script shows.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd
}

// kept are the settings of Windows itself that a script may need. Everything
// else in the environment stays behind: the user wrote it, a script may run
// as an administrator, and some settings make PowerShell load code.
var kept = []string{"SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT", "TEMP", "TMP", "USERPROFILE", "USERNAME",
	"USERDOMAIN", "APPDATA", "LOCALAPPDATA", "ProgramData", "ALLUSERSPROFILE", "PUBLIC", "ProgramFiles", "ProgramFiles(x86)",
	"ProgramW6432", "CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432", "COMPUTERNAME", "HOMEDRIVE",
	"HOMEPATH", "OS", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "PROCESSOR_LEVEL", "PROCESSOR_REVISION"}

// environment is what a script starts with: Windows' own settings, and
// programs and PowerShell modules from the folders of Windows only.
func environment() []string {
	sys := System32()
	shell := filepath.Join(sys, "WindowsPowerShell", "v1.0")
	env := []string{
		"Path=" + sys + ";" + filepath.Join(sys, "Wbem") + ";" + shell,
		"PSModulePath=" + filepath.Join(shell, "Modules"),
	}
	for _, name := range kept {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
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
		text := strings.TrimSpace(msg.String())
		if i := strings.IndexAny(text, "\r\n"); i > 0 {
			text = text[:i]
		}
		if text == "" {
			return "", err
		}
		return "", errors.New(text)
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
