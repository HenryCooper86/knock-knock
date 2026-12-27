package main

import (
	"errors"
	"fmt"
	"html"
	"os"
	"os/exec"
	"runtime"
	"strconv"
)

// showPage opens url in a browser, as the user uid if that is not negative. The
// caller has shown the address already, because opening a browser may not work.
func showPage(dir, url string, uid int) (remove func(), err error) {
	file, err := writePage(dir, url, uid)
	if err != nil {
		return nil, err
	}
	args := []string{"xdg-open", file}
	if runtime.GOOS == "darwin" {
		args[0] = "/usr/bin/open"
	}
	if uid >= 0 {
		args = append([]string{"sudo", "-n", "-u", "#" + strconv.Itoa(uid)}, args...)
	}
	// Some systems return only when the browser closes.
	go func() {
		if err := exec.Command(args[0], args[1:]...).Run(); err != nil {
			fmt.Fprintln(os.Stderr, "Could not open a browser; open the address yourself:", err)
		}
	}()
	return func() { os.Remove(file) }, nil
}

// writePage makes a private file that leads to url. As a program argument, the
// address and any secret in it would be visible to other local users.
func writePage(dir, url string, uid int) (string, error) {
	f, err := os.CreateTemp(dir, "knock-open-*.html") // mode 0600
	if err != nil {
		return "", err
	}
	if uid >= 0 {
		err = f.Chown(uid, -1)
	}
	_, werr := fmt.Fprintf(f, "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url=%s\"><a href=\"%[1]s\">Continue</a>\n", html.EscapeString(url))
	if err = errors.Join(err, werr, f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}
