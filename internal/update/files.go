package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
)

// The names of the files of a release with knk or knock-server in them, for a
// system and a kind of processor as Go calls them. The release tool has a test
// that it makes them.

// Archive is the file with just the program.
func Archive(program, version, system, arch string) string {
	end := ".tar.gz"
	if system == "windows" {
		end = ".zip"
	}
	return folder(program, version, system, arch) + end
}

// Deb is the package for Debian and its relatives.
func Deb(program, version, arch string) string { return program + "_" + version + "_" + arch + ".deb" }

// RPM is the package for Fedora, Red Hat and their relatives.
func RPM(program, version, arch string) string {
	if other := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[arch]; other != "" {
		arch = other
	}
	return program + "-" + version + "-1." + arch + ".rpm"
}

// Formula is what tells Homebrew how to build knk.
const Formula = "knk.rb"

func folder(program, version, system, arch string) string {
	return program + "_" + version + "_" + system + "_" + arch
}

// Program takes a program out of its archive for a system.
func Program(archive []byte, program, version, system, arch string) ([]byte, error) {
	name := folder(program, version, system, arch) + "/" + program
	if system == "windows" {
		z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, err
		}
		f, err := z.Open(name + ".exe")
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return all(f)
	}
	z, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	for t := tar.NewReader(z); ; {
		h, err := t.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("there is no %s in the archive", name)
		}
		if err != nil {
			return nil, err
		}
		if h.Name == name && h.Typeflag == tar.TypeReg {
			return all(t)
		}
	}
}

func all(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxFile+1))
	if err == nil && len(b) > maxFile {
		err = errors.New("the program is larger than it can be")
	}
	return b, err
}
