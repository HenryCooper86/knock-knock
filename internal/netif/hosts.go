package netif

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// HostsFile is where the operating system looks up names before asking DNS.
const HostsFile = "/etc/hosts"

const (
	hostsStart = "# knock-knock start: managed automatically, do not edit"
	hostsEnd   = "# knock-knock end"
)

// Name gives an address a full name and, if nothing else uses it, a short one.
type Name struct {
	IP          netip.Addr
	Full, Short string
}

// reserved short names mean something to operating systems or programs.
var reserved = map[string]bool{"localhost": true, "broadcasthost": true, "wpad": true, "isatap": true, "local": true, "localdomain": true}

// SetHosts replaces this program's lines in a hosts file, leaving the rest
// alone. Without names it removes them.
func SetHosts(file string, names []Name) error {
	file, err := filepath.EvalSymlinks(file)
	if err != nil {
		return err
	}
	old, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	now, err := editHosts(old, names, host)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if bytes.Equal(old, now) {
		return nil
	}
	return replaceFile(file, now)
}

func editHosts(old []byte, names []Name, hostname string) ([]byte, error) {
	var keep bytes.Buffer
	hostname = strings.ToLower(hostname)
	first, _, _ := strings.Cut(hostname, ".")
	taken := map[string]bool{hostname: true, first: true}
	inside := false
	for line := range bytes.Lines(old) {
		switch text := strings.TrimSpace(string(line)); {
		case text == hostsStart && !inside:
			inside = true
		case text == hostsEnd && inside:
			inside = false
		case text == hostsStart || text == hostsEnd:
			return nil, errors.New("the knock-knock lines are damaged; delete them by hand")
		case !inside:
			keep.Write(line)
			text, _, _ = strings.Cut(text, "#")
			if f := strings.Fields(text); len(f) > 1 {
				for _, n := range f[1:] {
					taken[strings.ToLower(n)] = true
				}
			}
		}
	}
	if inside {
		return nil, errors.New("the knock-knock lines are damaged; delete them by hand")
	}
	var add strings.Builder
	for _, n := range names {
		if taken[n.Full] {
			continue
		}
		fmt.Fprintf(&add, "%s\t%s", n.IP, n.Full)
		if n.Short != "" && !taken[n.Short] && !reserved[n.Short] && !strings.HasPrefix(n.Short, "ip6-") {
			add.WriteString(" " + n.Short)
		}
		add.WriteByte('\n')
	}
	if add.Len() > 0 {
		if b := keep.Bytes(); len(b) > 0 && b[len(b)-1] != '\n' {
			keep.WriteByte('\n')
		}
		keep.WriteString(hostsStart + "\n" + add.String() + hostsEnd + "\n")
	}
	return keep.Bytes(), nil
}

// replaceFile swaps the file in one step, so a crash cannot leave half of it.
// A file mounted into a container cannot be swapped and is rewritten instead.
func replaceFile(file string, data []byte) error {
	err := swapFile(file, data)
	if err == nil {
		return nil
	}
	if !errors.Is(err, syscall.EBUSY) && !errors.Is(err, syscall.EXDEV) {
		return err
	}
	f, err := os.OpenFile(file, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.WriteAt(data, 0); err != nil {
		return err
	}
	if err := f.Truncate(int64(len(data))); err != nil {
		return err
	}
	return f.Sync()
}

func swapFile(file string, data []byte) error {
	fi, err := os.Stat(file)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), ".hosts-knock-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // does nothing after a successful rename
	defer tmp.Close()
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if err := tmp.Chown(int(st.Uid), int(st.Gid)); err != nil {
			return err
		}
	}
	if err := errors.Join(tmp.Chmod(fi.Mode().Perm()), copyLabel(file, tmp)); err != nil {
		return err
	}
	if _, err := io.Copy(tmp, bytes.NewReader(data)); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}
