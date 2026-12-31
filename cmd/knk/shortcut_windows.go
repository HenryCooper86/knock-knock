package main

import (
	"context"
	_ "embed"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/HenryCooper86/knock-knock/internal/pwsh"
)

//go:embed shortcut/knock.ico
var windowsIcon []byte

// shortcutPath is where the shortcut goes: the desktop, wherever this user's
// is. KNOCK_SHORTCUT_DIR moves it, for tests.
func shortcutPath() string {
	if dir := os.Getenv("KNOCK_SHORTCUT_DIR"); dir != "" {
		return filepath.Join(dir, "Knock.lnk")
	}
	dir, err := windows.KnownFolderPath(windows.FOLDERID_Desktop, windows.KF_FLAG_DEFAULT)
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, "Knock.lnk")
}

// Windows makes shortcuts itself, when it is asked the way a script asks.
// What changes comes from the environment and never as part of the script.
// The shortcut starts the dashboard with its window made small: closing
// that window is another way to stop it.
const windowsShortcut = `
$shell = New-Object -ComObject WScript.Shell
$s = $shell.CreateShortcut($env:KNOCK_SHORTCUT_FILE)
$s.TargetPath = $env:KNOCK_SHORTCUT_PROGRAM
$s.Arguments = $env:KNOCK_SHORTCUT_ARGS
$s.WorkingDirectory = Split-Path -Parent $env:KNOCK_SHORTCUT_PROGRAM
$s.IconLocation = $env:KNOCK_SHORTCUT_ICON + ',0'
$s.Description = 'Manage your private network'
$s.WindowStyle = 7
$s.Save()
`

func writeShortcut(path, self string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// The icon is a file of its own, kept with this user's other settings.
	icons := filepath.Dir(path)
	if os.Getenv("KNOCK_SHORTCUT_DIR") == "" {
		dir, err := os.UserCacheDir() // the folder for an app's own files
		if err != nil {
			return err
		}
		icons = filepath.Join(dir, "knock-knock")
	}
	if err := os.MkdirAll(icons, 0o755); err != nil {
		return err
	}
	icon := filepath.Join(icons, "knock.ico")
	if err := os.WriteFile(icon, windowsIcon, 0o644); err != nil {
		return err
	}
	_, err := pwsh.Run(context.Background(), windowsShortcut,
		"KNOCK_SHORTCUT_FILE="+path, "KNOCK_SHORTCUT_PROGRAM="+self,
		"KNOCK_SHORTCUT_ARGS=dashboard --idle "+shortcutIdle, "KNOCK_SHORTCUT_ICON="+icon)
	return err
}
