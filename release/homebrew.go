package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/version"
)

// Homebrew builds knk on the computer of whoever installs it. It gets the
// source from an archive of ours and not from the one GitHub makes for each
// tag, because that one is on no list that is signed.

//go:embed homebrew/knk.rb
var formula string

func sourceName() string { return "knk_" + version.Knock + "_source" }

// homebrew writes the source of the programs, and the formula that says how
// to build it.
func homebrew(ctx context.Context, dir string, at time.Time) error {
	list, err := tell(ctx, nil, "git", "ls-files", "-z", "--", "cmd", "internal", "go.mod", "go.sum", "LICENSE")
	if err != nil {
		return err
	}
	var files []file
	for name := range strings.SplitSeq(strings.Trim(list, "\x00"), "\x00") {
		b, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		files = append(files, file{name, 0o644, b})
	}
	b, err := packTar(sourceName(), at, files)
	if err != nil {
		return err
	}
	archive := sourceName() + ".tar.gz"
	if err := os.WriteFile(filepath.Join(dir, archive), b, 0o644); err != nil {
		return err
	}
	text := strings.NewReplacer(
		"VERSION", version.Knock,
		"SHA256", fmt.Sprintf("%x", sha256.Sum256(b)),
		"URL", "https://github.com/"+repository+"/releases/download/v"+version.Knock+"/"+archive,
	).Replace(formula)
	return os.WriteFile(filepath.Join(dir, "knk.rb"), []byte(text), 0o644)
}
