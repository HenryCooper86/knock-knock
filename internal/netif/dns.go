package netif

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

const (
	// ResolvFile lists the DNS servers of a Linux device.
	ResolvFile = "/etc/resolv.conf"
	// ResolverDir holds one file per domain that macOS asks other servers about.
	ResolverDir = "/etc/resolver"

	resolvWas    = "# knock-knock was: "
	resolverMark = "# knock-knock: managed automatically, do not edit"
)

// editResolv points a resolv.conf at one server, or with an invalid address
// puts back what was there. The servers it replaced stay in the file as
// comments, so that it can be restored by this program or by hand even after
// a restart of the machine. It returns those servers.
func editResolv(old []byte, to netip.Addr) (now []byte, was []netip.Addr, err error) {
	var orig []string
	inside := false
	for line := range strings.Lines(string(old)) {
		line = strings.TrimRight(line, "\r\n")
		switch text := strings.TrimSpace(line); {
		case text == hostsStart && !inside:
			inside = true
		case text == hostsEnd && inside:
			inside = false
		case text == hostsStart || text == hostsEnd:
			return nil, nil, errors.New("the knock-knock lines are damaged; delete them by hand")
		case inside:
		case strings.HasPrefix(text, resolvWas):
			orig = append(orig, strings.TrimPrefix(text, resolvWas))
		default:
			orig = append(orig, line)
		}
	}
	if inside {
		return nil, nil, errors.New("the knock-knock lines are damaged; delete them by hand")
	}
	var out strings.Builder
	if to.IsValid() {
		fmt.Fprintf(&out, "%s\nnameserver %s\n%s\n", hostsStart, to, hostsEnd)
	}
	for _, line := range orig {
		f := strings.Fields(line)
		if len(f) > 1 && f[0] == "nameserver" {
			if ip, err := netip.ParseAddr(f[1]); err == nil && ip.Unmap() != to {
				was = append(was, ip.Unmap())
			}
			if to.IsValid() {
				out.WriteString(resolvWas)
			}
		}
		out.WriteString(line + "\n")
	}
	return []byte(out.String()), was, nil
}

func setResolv(file string, to netip.Addr) ([]netip.Addr, error) {
	real, err := filepath.EvalSymlinks(file)
	if err != nil {
		if !to.IsValid() && errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	// systemd-resolved writes this file itself and would undo any change.
	if strings.HasPrefix(real, "/run/systemd/resolve/") {
		if !to.IsValid() {
			return nil, nil
		}
		return nil, errors.New("not applied: this device uses systemd-resolved, which signed DNS servers do not work with yet")
	}
	old, err := os.ReadFile(real)
	if err != nil {
		return nil, err
	}
	now, was, err := editResolv(old, to)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if bytes.Equal(old, now) {
		return was, nil
	}
	return was, replaceFile(real, now)
}

// setResolvers writes one file per domain in the form macOS reads, and removes
// the files it wrote earlier for domains that are gone. It never touches a
// file that something else put there.
func setResolvers(dir string, zones []Zone) error {
	want := map[string][]byte{}
	for _, z := range zones {
		// A domain becomes a file name. The log checks them, and so does this.
		if z.Domain == "." || z.Domain != filepath.Base(z.Domain) || strings.HasPrefix(z.Domain, ".") || len(z.Servers) == 0 {
			continue
		}
		b := resolverMark + "\n"
		for _, ip := range z.Servers {
			b += "nameserver " + ip.String() + "\n"
		}
		want[z.Domain] = []byte(b)
	}
	files, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var errs error
	for _, f := range files {
		p := filepath.Join(dir, f.Name())
		old, err := os.ReadFile(p)
		if err != nil || !bytes.HasPrefix(old, []byte(resolverMark)) {
			if _, clash := want[f.Name()]; clash {
				errs = errors.Join(errs, fmt.Errorf("%s: not applied, because something else already chose the DNS servers for it in %s", f.Name(), p))
				delete(want, f.Name())
			}
			continue
		}
		now, keep := want[f.Name()]
		delete(want, f.Name())
		if !keep {
			errs = errors.Join(errs, os.Remove(p))
		} else if !bytes.Equal(old, now) {
			errs = errors.Join(errs, os.WriteFile(p, now, 0o644))
		}
	}
	if len(want) > 0 {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return errors.Join(errs, err)
		}
	}
	for name, b := range want {
		errs = errors.Join(errs, os.WriteFile(filepath.Join(dir, name), b, 0o644))
	}
	return errs
}
