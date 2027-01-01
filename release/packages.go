package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/version"
)

// Packages for Linux: .deb for Debian and Ubuntu, .rpm for Fedora, Red Hat and
// their relatives. Both are simple enough to write here, and a library for it
// would run on the computer that has the release key.

//go:embed linux
var linux embed.FS

// pkg is what both kinds of package are made from.
type pkg struct {
	name, arch    string // arch as Go calls it
	summary, text string
	files         []file // folders too, if they belong to the package alone
	// What runs, as root, once the files are there, before they are taken
	// away, and after. Only the first also runs for an update.
	installed, removing, removed string
}

const homepage = "https://github.com/HenryCooper86/knock-knock"

func (t target) pkg(program, license []byte) pkg {
	script := func(when string) string {
		b, _ := linux.ReadFile("linux/" + t.program + "." + when + ".sh") // none is fine
		return string(b)
	}
	p := pkg{name: t.program, arch: t.arch, installed: script("installed"), removing: script("removing"), removed: script("removed"), files: []file{
		{"usr/bin/" + t.program, 0o755, program},
		{"usr/share/doc/" + t.program, fs.ModeDir | 0o755, nil},
		{"usr/share/doc/" + t.program + "/copyright", 0o644, license},
	}}
	if t.program == "knk" {
		p.summary = "Private network between your devices (command)"
		p.text = "knk connects this device to a knock-knock network, and lets an admin manage one.\nEvery device checks the signed rules itself, so the server is not trusted."
		return p
	}
	p.summary = "Private network between your devices (control server)"
	p.text = "knock-server passes signed changes and messages between the devices of a\nknock-knock network. It holds no key that could change the network."
	unit, _ := linux.ReadFile("linux/knock-server.service")
	conf, _ := linux.ReadFile("linux/knock-server.conf")
	p.files = append(p.files, file{"usr/lib/systemd/system/knock-server.service", 0o644, unit}, file{"etc/knock-server.conf", 0o644, conf})
	return p
}

// isConfig says which files belong to whoever runs the computer. An update
// does not write over what they changed.
func isConfig(f file) bool { return strings.HasPrefix(f.name, "etc/") }

// packages writes the .deb and the .rpm of one program.
func (t target) packages(dir string, at time.Time, program, license []byte) error {
	p := t.pkg(program, license)
	for _, x := range []struct {
		name string
		make func(time.Time) ([]byte, error)
	}{{p.debName(), p.deb}, {p.rpmName(), p.rpm}} {
		b, err := x.make(at)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, x.name), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (p pkg) debName() string { return p.name + "_" + version.Knock + "_" + p.arch + ".deb" }

// deb is an archive of three: the version of the format, what dpkg has to
// know, and the files. See deb(5).
func (p pkg) deb(at time.Time) ([]byte, error) {
	size := 0
	for _, f := range p.files {
		size += len(f.data)
	}
	more := ""
	if p.name == "knk" {
		more = "Recommends: ca-certificates\n" // for 'knk update', which asks GitHub; Fedora always has it
	}
	control := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: knock-knock, %s/issues\nInstalled-Size: %d\n%sSection: net\nPriority: optional\nHomepage: %s\nDescription: %s\n %s\n",
		p.name, version.Knock, p.arch, homepage, size/1024, more, homepage, p.summary, strings.ReplaceAll(p.text, "\n", "\n "))
	about := []file{{"control", 0o644, []byte(control)}}
	var own strings.Builder
	for _, f := range p.files {
		if isConfig(f) {
			fmt.Fprintf(&own, "/%s\n", f.name)
		}
	}
	if own.Len() > 0 {
		about = append(about, file{"conffiles", 0o644, []byte(own.String())})
	}
	for _, s := range []struct{ name, when, does string }{{"postinst", "configure", p.installed}, {"prerm", "remove", p.removing}, {"postrm", "remove", p.removed}} {
		if s.does != "" {
			about = append(about, file{s.name, 0o755, []byte("#!/bin/sh\nset -e\n[ \"$1\" = " + s.when + " ] || exit 0\n" + s.does)})
		}
	}
	// dpkg makes no folder that is not in the package.
	files := slices.Clone(p.files)
	for _, f := range p.files {
		for d := path.Dir(f.name); d != "."; d = path.Dir(d) {
			if !slices.ContainsFunc(files, func(x file) bool { return x.name == d }) {
				files = append(files, file{d, fs.ModeDir | 0o755, nil})
			}
		}
	}
	slices.SortFunc(files, func(a, b file) int { return strings.Compare(a.name, b.name) })

	first, err := packTar(".", at, about)
	second, err2 := packTar(".", at, files)
	if err := errors.Join(err, err2); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	for _, f := range []file{{"debian-binary", 0, []byte("2.0\n")}, {"control.tar.gz", 0, first}, {"data.tar.gz", 0, second}} {
		fmt.Fprintf(&b, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", f.name, at.Unix(), 0, 0, "100644", len(f.data))
		b.Write(f.data)
		if b.Len()%2 == 1 {
			b.WriteByte('\n')
		}
	}
	return b.Bytes(), nil
}

var rpmArch = map[string]string{"amd64": "x86_64", "arm64": "aarch64"}

func (p pkg) rpmName() string { return p.name + "-" + version.Knock + "-1." + rpmArch[p.arch] + ".rpm" }

// The kinds of value in an RPM header.
const (
	rpmInt16   = 3
	rpmInt32   = 4
	rpmString  = 6
	rpmBinary  = 7
	rpmStrings = 8
	rpmLocal   = 9 // a string that could be there in several languages
)

// rpmHeader collects values under their numbers, which have to go up.
type rpmHeader struct {
	index, data bytes.Buffer
	entries     int32
}

func (h *rpmHeader) add(tag, kind, count int32, data []byte) {
	for align := map[int32]int{rpmInt16: 2, rpmInt32: 4}[kind]; align > 0 && h.data.Len()%align != 0; {
		h.data.WriteByte(0)
	}
	binary.Write(&h.index, binary.BigEndian, []int32{tag, kind, int32(h.data.Len()), count})
	h.data.Write(data)
	h.entries++
}

func (h *rpmHeader) text(tag int32, s string)  { h.add(tag, rpmString, 1, []byte(s+"\x00")) }
func (h *rpmHeader) local(tag int32, s string) { h.add(tag, rpmLocal, 1, []byte(s+"\x00")) }
func (h *rpmHeader) texts(tag int32, s ...string) {
	h.add(tag, rpmStrings, int32(len(s)), []byte(strings.Join(s, "\x00")+"\x00"))
}
func (h *rpmHeader) numbers(tag int32, n ...int32) {
	b, _ := binary.Append(nil, binary.BigEndian, n)
	h.add(tag, rpmInt32, int32(len(n)), b)
}
func (h *rpmHeader) shorts(tag int32, n ...uint16) {
	b, _ := binary.Append(nil, binary.BigEndian, n)
	h.add(tag, rpmInt16, int32(len(n)), b)
}

// bytes returns the header as it is in the file. Its first entry, region, says
// that everything after it belongs together and is not changed any more.
func (h *rpmHeader) bytes(region int32) []byte {
	const entry = 16
	b := []byte{0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0}
	b, _ = binary.Append(b, binary.BigEndian, []int32{h.entries + 1, int32(h.data.Len() + entry), region, rpmBinary, int32(h.data.Len()), entry})
	b = append(append(b, h.index.Bytes()...), h.data.Bytes()...)
	b, _ = binary.Append(b, binary.BigEndian, []int32{region, rpmBinary, -(h.entries + 1) * entry, entry})
	return b
}

// rpm writes version 4 of the format, which every system that uses RPM reads.
// See https://rpm-software-management.github.io/rpm/manual/format_v4.html
func (p pkg) rpm(at time.Time) ([]byte, error) {
	files := slices.Clone(p.files)
	slices.SortFunc(files, func(a, b file) int { return strings.Compare(a.name, b.name) })

	// The files, as cpio has them.
	var cpio bytes.Buffer
	stamp := int32(at.Unix())
	entry := func(number int, mode uint16, name string, data []byte) {
		fmt.Fprintf(&cpio, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%s\x00", number, mode, 0, 0, 1, stamp, len(data), 0, 0, 0, 0, len(name)+1, 0, name)
		cpio.Write(make([]byte, -cpio.Len()&3))
		cpio.Write(data)
		cpio.Write(make([]byte, -cpio.Len()&3))
	}
	var sizes, times, flags, devices, inodes, checks, dirAt []int32
	var modes, rdevs []uint16
	var sums, links, langs, owners, bases, dirs []string
	total := int32(0)
	for i, f := range files {
		mode, sum, flag := uint16(0o100000)|uint16(f.mode.Perm()), fmt.Sprintf("%x", sha256.Sum256(f.data)), int32(0)
		switch {
		case f.mode.IsDir():
			mode, sum = 0o040000|uint16(f.mode.Perm()), ""
		case isConfig(f):
			flag = 1 | 1<<4 // one of theirs, and a changed one stays
		case path.Base(f.name) == "copyright":
			flag = 1 << 7 // a license, which stays where documents are left out
		}
		entry(i+1, mode, "./"+f.name, f.data)
		dir, base := path.Split("/" + f.name)
		if !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
		total += int32(len(f.data))
		sizes, times, flags, devices, inodes, checks, dirAt = append(sizes, int32(len(f.data))), append(times, stamp), append(flags, flag), append(devices, 1), append(inodes, int32(i+1)), append(checks, -1), append(dirAt, int32(slices.Index(dirs, dir)))
		modes, rdevs = append(modes, mode), append(rdevs, 0)
		sums, links, langs, owners, bases = append(sums, sum), append(links, ""), append(langs, ""), append(owners, "root"), append(bases, base)
	}
	entry(0, 0, "TRAILER!!!", nil)
	var payload bytes.Buffer
	z, err := gzip.NewWriterLevel(&payload, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	_, err = z.Write(cpio.Bytes())
	if err := errors.Join(err, z.Close()); err != nil {
		return nil, err
	}
	if cpio.Len() > math.MaxInt32 {
		return nil, errors.New("too large for this kind of package")
	}

	// What it needs of RPM itself, and of the system for each script.
	const less, equal, rpmlib, shell = 1 << 1, 1 << 3, 1 << 24, "/bin/sh"
	needs, needVersions, needFlags := []string{"rpmlib(CompressedFileNames)", "rpmlib(FileDigests)", "rpmlib(PayloadFilesHavePrefix)"}, []string{"3.0.4-1", "4.6.0-1", "4.0-1"}, []int32{rpmlib | less | equal, rpmlib | less | equal, rpmlib | less | equal}
	const onlyRemoved = "[ \"$1\" = 0 ] || exit 0\n" // it is 1 when a newer one takes its place
	scripts := []struct {
		text             string
		tag, runs, needs int32
	}{{p.installed, 1024, 1086, 1 << 10}, {p.removing, 1025, 1087, 1 << 11}, {p.removed, 1026, 1088, 1 << 12}}
	for i := range scripts {
		if s := &scripts[i]; s.text != "" {
			needs, needVersions, needFlags = append(needs, shell), append(needVersions, ""), append(needFlags, s.needs)
			if i > 0 {
				s.text = onlyRemoved + s.text
			}
		}
	}

	var h rpmHeader
	h.texts(100, "C") // languages
	h.text(1000, p.name)
	h.text(1001, version.Knock)
	h.text(1002, "1") // release
	h.local(1004, p.summary)
	h.local(1005, p.text)
	h.numbers(1006, stamp)
	h.text(1007, "localhost") // where it was built, which must not matter
	h.numbers(1009, total)
	h.text(1014, "MIT, and others for what is built in; see copyright")
	h.local(1016, "Unspecified")
	h.text(1020, homepage)
	h.text(1021, "linux")
	h.text(1022, rpmArch[p.arch])
	for _, s := range scripts {
		if s.text != "" {
			h.text(s.tag, s.text)
		}
	}
	h.numbers(1028, sizes...)
	h.shorts(1030, modes...)
	h.shorts(1033, rdevs...)
	h.numbers(1034, times...)
	h.texts(1035, sums...)
	h.texts(1036, links...)
	h.numbers(1037, flags...)
	h.texts(1039, owners...)
	h.texts(1040, owners...)                            // groups
	h.text(1044, p.name+"-"+version.Knock+"-1.src.rpm") // without it, this would be one of source
	h.numbers(1045, checks...)
	h.texts(1047, p.name) // it provides itself
	h.numbers(1048, needFlags...)
	h.texts(1049, needs...)
	h.texts(1050, needVersions...)
	h.text(1064, "4.14.0") // the RPM that it is made for
	for _, s := range scripts {
		if s.text != "" {
			h.text(s.runs, shell)
		}
	}
	h.numbers(1095, devices...)
	h.numbers(1096, inodes...)
	h.texts(1097, langs...)
	h.numbers(1112, equal)
	h.texts(1113, version.Knock+"-1")
	h.numbers(1116, dirAt...)
	h.texts(1117, bases...)
	h.texts(1118, dirs...)
	h.text(1124, "cpio")
	h.text(1125, "gzip")
	h.text(1126, "9")
	h.numbers(5011, 8) // the checksums are SHA-256
	h.text(5062, "utf-8")
	h.texts(5092, fmt.Sprintf("%x", sha256.Sum256(payload.Bytes())))
	h.numbers(5093, 8)
	header := h.bytes(63)

	var check rpmHeader
	check.text(273, fmt.Sprintf("%x", sha256.Sum256(header)))
	check.numbers(1000, int32(len(header)+payload.Len()))
	check.numbers(1007, int32(cpio.Len()))

	lead := make([]byte, 96) // from the first RPM; only the first bytes still matter
	copy(lead, []byte{0xed, 0xab, 0xee, 0xdb, 3, 0, 0, 0, 0, 0})
	copy(lead[10:75], p.name+"-"+version.Knock+"-1")
	lead[77], lead[79] = 1, 5
	b := append(lead, check.bytes(62)...)
	b = append(b, make([]byte, -len(b)&7)...)
	return append(append(b, header...), payload.Bytes()...), nil
}
