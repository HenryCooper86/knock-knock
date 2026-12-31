package main

import (
	"context"
	"os/exec"

	"github.com/HenryCooper86/knock-knock/internal/pwsh"
)

// The window is made by Windows, not by the page. What is typed in it goes
// straight to this program, so no browser, and no extension in one, ever
// holds it. The text and the button come from the environment, never as part
// of the script, and the answer goes to standard output, as bytes: there is
// no console here whose way of writing letters could get in between.
const windowsWindow = `
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$form = New-Object System.Windows.Forms.Form
$form.Text = 'knock'
$form.Font = New-Object System.Drawing.Font('Segoe UI', 10)
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.MinimizeBox = $false
$form.ShowInTaskbar = $true
$form.TopMost = $true
$form.AutoSize = $true
$form.AutoSizeMode = 'GrowAndShrink'

$rows = New-Object System.Windows.Forms.FlowLayoutPanel
$rows.FlowDirection = 'TopDown'
$rows.WrapContents = $false
$rows.AutoSize = $true
$rows.AutoSizeMode = 'GrowAndShrink'
$rows.Padding = New-Object System.Windows.Forms.Padding 18

$label = New-Object System.Windows.Forms.Label
$label.Text = $env:KNOCK_WINDOW_TEXT
$label.AutoSize = $true
$label.MaximumSize = New-Object System.Drawing.Size 500, 0
$label.Margin = New-Object System.Windows.Forms.Padding 3, 3, 3, 14

$box = New-Object System.Windows.Forms.TextBox
$box.Width = 500
$box.Margin = New-Object System.Windows.Forms.Padding 3, 3, 3, 16
if ($env:KNOCK_WINDOW_HIDDEN -eq '1') { $box.UseSystemPasswordChar = $true }

$buttons = New-Object System.Windows.Forms.FlowLayoutPanel
$buttons.FlowDirection = 'RightToLeft'
$buttons.WrapContents = $false
$buttons.Width = 506
$buttons.Height = 40
$buttons.Margin = New-Object System.Windows.Forms.Padding 0

$cancel = New-Object System.Windows.Forms.Button
$cancel.Text = 'Cancel'
$cancel.AutoSize = $true
$cancel.MinimumSize = New-Object System.Drawing.Size 96, 32
$cancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel

$ok = New-Object System.Windows.Forms.Button
$ok.Text = $env:KNOCK_WINDOW_BUTTON
$ok.AutoSize = $true
$ok.MinimumSize = New-Object System.Drawing.Size 96, 32
$ok.DialogResult = [System.Windows.Forms.DialogResult]::OK

$buttons.Controls.Add($cancel)
$buttons.Controls.Add($ok)
$rows.Controls.Add($label)
$rows.Controls.Add($box)
$rows.Controls.Add($buttons)
$form.Controls.Add($rows)
$form.AcceptButton = $ok
$form.CancelButton = $cancel
$form.Add_Shown({ $form.Activate(); $box.Select() })

if ($form.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { exit 1 }
$bytes = [System.Text.Encoding]::UTF8.GetBytes($box.Text)
$out = [Console]::OpenStandardOutput()
$out.Write($bytes, 0, $bytes.Length)
$out.Flush()
`

// osWindow is the command that shows the window on this system.
func osWindow(ctx context.Context, text, button string, hidden bool) (*exec.Cmd, error) {
	cmd := pwsh.Command(ctx, windowsWindow)
	mode := "0"
	if hidden {
		mode = "1"
	}
	cmd.Env = append(cmd.Env, "KNOCK_WINDOW_TEXT="+text, "KNOCK_WINDOW_BUTTON="+button, "KNOCK_WINDOW_HIDDEN="+mode)
	return cmd, nil
}
