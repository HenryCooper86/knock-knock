package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/server"
)

// service is what the package calls it.
const service = "knock-server"

// tell says something to systemd, if that started this server. So "systemctl
// start" says when one does not answer. See sd_notify(3).
func tell(what string) error {
	c, err := net.Dial("unixgram", os.Getenv("NOTIFY_SOCKET"))
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte(what))
	return err
}

// report keeps telling systemd whether the network can do without this server
// for a moment. An update asks for it, and "systemctl status" shows it. Only
// the running server can know, and nobody else has to.
func report(ctx context.Context, s *server.Server) {
	for {
		at := time.Now()
		tell(status(at, s.Spare))
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

func status(at time.Time, spare func() (string, bool)) string {
	says, ok := spare()
	word := "WAIT"
	if ok {
		word = "OK"
	}
	return "STATUS=" + word + " " + at.UTC().Format(time.RFC3339Nano) + " " + says
}

// readStatus is the other side of status.
func readStatus(text string) (at time.Time, says string, ok bool) {
	f := strings.SplitN(text, " ", 3)
	if len(f) < 3 {
		return at, "", false
	}
	at, err := time.Parse(time.RFC3339Nano, f[1])
	return at, f[2], err == nil && f[0] == "OK"
}

// show asks systemd for one property of the service.
func show(property string) string {
	out, _ := exec.Command("systemctl", "show", "--property="+property, "--value", service).Output()
	return strings.TrimSpace(string(out))
}

// spared waits until the network can do without this server, and says why it
// cannot if that takes too long. What the server said before this was called
// does not count: another one may have been stopped since.
func spared(wait time.Duration) (says string, ok bool) {
	called, told := time.Now(), false
	says = "The server that runs now does not say whether the network can go on while it restarts."
	for {
		if at, text, fine := readStatus(show("StatusText")); text != "" && !at.Before(called) {
			if says = text; fine {
				return says, true
			}
			if !told {
				told = true
				fmt.Println(says, "Waiting for that.")
			}
		}
		if time.Since(called) > wait {
			return says, false
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// steady is how long a new server has to run before it counts as working.
const steady = 6 * time.Second

// runs is the program that the service runs, also if another one has its place
// by now.
func runs() string {
	exe, _ := os.Readlink("/proc/" + show("MainPID") + "/exe")
	return strings.TrimSuffix(exe, " (deleted)")
}

// stays waits until the service runs the program that is at path now, and has
// gone on doing so for a while. It gives up early when systemd had to start it
// twice more, since nobody is served meanwhile.
func stays(path string, wait time.Duration) bool {
	restarts := func() int { // systemd before 235 does not count them
		n, _ := strconv.Atoi(show("NRestarts"))
		return n
	}
	first := restarts()
	var since time.Time
	before := ""
	for start := time.Now(); time.Since(start) < wait; time.Sleep(300 * time.Millisecond) {
		pid := ""
		if show("ActiveState") == "active" {
			pid = show("MainPID")
			runs, err1 := os.Stat("/proc/" + pid + "/exe")
			want, err2 := os.Stat(path)
			if err1 != nil || err2 != nil || !os.SameFile(runs, want) {
				pid = ""
			}
		}
		if pid == "" || pid != before {
			before, since = pid, time.Now()
		} else if time.Since(since) > steady {
			return true
		}
		if restarts() >= first+2 {
			return false
		}
	}
	return false
}
