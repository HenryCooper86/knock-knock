package pwsh

import (
	"strings"
	"testing"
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
