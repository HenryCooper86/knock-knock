package pwsh

import (
	"strings"
	"testing"
	"time"
)

func TestRun(t *testing.T) {
	// What changes arrives through the environment, whatever is in it.
	const odd = `it's "quoted"; $(throw 'x') & more`
	got, err := Run(t.Context(), `Write-Output $env:KNOCK_TEST_VALUE`, "KNOCK_TEST_VALUE="+odd)
	if err != nil || got != odd {
		t.Fatalf("got %q (%v)", got, err)
	}
	// A script that fails says why, and what came after it did not run.
	_, err = Run(t.Context(), "throw 'the reason'\nWrite-Output 'went on'")
	if err == nil || !strings.Contains(err.Error(), "the reason") {
		t.Fatalf("a failing script: %v", err)
	}
	if _, err := Run(t.Context(), `Get-Item 'C:\no\such\file'`); err == nil {
		t.Fatal("a command that failed did not stop the script")
	}
}

// A script finds its modules in the folder of Windows and nowhere else, and
// starts quickly all the same.
func TestEnvironment(t *testing.T) {
	t.Setenv("PSModulePath", `C:\Users\Public\Modules`)
	t.Setenv("COR_PROFILER", "{00000000-0000-0000-0000-000000000000}")
	start := time.Now()
	got, err := Run(t.Context(), `Write-Output ($env:PSModulePath + '|' + $env:COR_PROFILER + '|' + (Get-Command Get-NetFirewallRule).Module.ModuleBase)`)
	if err != nil {
		t.Fatal(err)
	}
	part := strings.Split(got, "|")
	if len(part) != 3 || strings.Contains(strings.ToLower(part[0]), "public") || part[1] != "" || !strings.HasPrefix(strings.ToLower(part[2]), strings.ToLower(System32())) {
		t.Errorf("a script starts with %q", got)
	}
	if took := time.Since(start); took > 15*time.Second {
		t.Errorf("a script took %s to start", took.Round(time.Second))
	}
}

// Parse says what is wrong with the way a script is written, without running
// it. Tests of scripts that show windows use it.
func TestParse(t *testing.T) {
	if err := Parse(t.Context(), "if ($true) { 'fine' }"); err != nil {
		t.Error(err)
	}
	if err := Parse(t.Context(), "if ($true) { 'not closed'"); err == nil {
		t.Error("took a script with a brace missing")
	}
}
