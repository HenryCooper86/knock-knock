package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/sys/unix"

	"knock-knock/internal/node"
	"knock-knock/internal/trust"
)

// sealed is an admin key that only a passphrase opens, so that a copy of the
// file, such as a backup or a stolen disk, is not a copy of the key.
type sealed struct {
	Salt   []byte `json:"salt"`
	Nonce  []byte `json:"nonce"`
	Box    []byte `json:"box"`
	Time   uint32 `json:"time"`
	Memory uint32 `json:"memory_kb"`
}

const (
	sealTime   = 3
	sealMemory = 64 << 10 // KB
	minPhrase  = 10
)

func sealKey(time, memory uint32, phrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(phrase), salt, time, memory, 2, chacha20poly1305.KeySize)
}

// seal locks seed with phrase. The network is bound in, so a sealed key
// cannot be moved into the file of another network.
func seal(seed []byte, phrase string, network trust.Hash) (*sealed, error) {
	s := &sealed{Salt: make([]byte, 16), Nonce: make([]byte, chacha20poly1305.NonceSizeX), Time: sealTime, Memory: sealMemory}
	rand.Read(s.Salt)
	rand.Read(s.Nonce)
	box, err := chacha20poly1305.NewX(sealKey(s.Time, s.Memory, phrase, s.Salt))
	if err != nil {
		return nil, err
	}
	s.Box = box.Seal(nil, s.Nonce, seed, network[:])
	return s, nil
}

var errPhrase = errors.New("that is not the passphrase")

func (s *sealed) open(phrase string, network trust.Hash) ([]byte, error) {
	// The file could have been written by anyone. Do not let it ask for all
	// the memory there is.
	if len(s.Nonce) != chacha20poly1305.NonceSizeX || s.Time < 1 || s.Time > 16 || s.Memory < 8<<10 || s.Memory > 1<<20 {
		return nil, errors.New("admin key file is damaged")
	}
	box, err := chacha20poly1305.NewX(sealKey(s.Time, s.Memory, phrase, s.Salt))
	if err != nil {
		return nil, err
	}
	seed, err := box.Open(nil, s.Nonce, s.Box, network[:])
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errPhrase
	}
	return seed, nil
}

// stdin is the one reader of standard input, so that a line read for one
// question does not swallow the answer to the next.
var stdin = bufio.NewReader(os.Stdin)

// askPassphrase reads a passphrase without showing it. It asks on the
// terminal even when standard input is a file or a pipe, which a command such
// as 'knock policy apply -' has already read. Tests replace it.
var askPassphrase = func(prompt string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		// No terminal: take a line, so that a script can pipe one in.
		line, err := stdin.ReadString('\n')
		if line = strings.TrimRight(line, "\r\n"); line == "" {
			return "", errors.Join(errors.New("the admin key on this computer needs its passphrase, and there is no terminal to ask on"), err)
		}
		return line, nil
	}
	defer tty.Close()
	fd := int(tty.Fd())
	old, err := unix.IoctlGetTermios(fd, getTermios)
	if err != nil {
		return "", err
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, setTermios, &quiet); err != nil {
		return "", err
	}
	restore := sync.OnceFunc(func() {
		unix.IoctlSetTermios(fd, setTermios, old)
		fmt.Fprintln(tty)
	})
	defer restore()
	// Reading a terminal cannot be interrupted, and the rest of knock only
	// notes a signal for later. Put the terminal back and leave.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, unix.SIGINT, unix.SIGTERM, unix.SIGHUP, unix.SIGQUIT)
	done := make(chan struct{})
	defer close(done)
	defer signal.Stop(stop)
	go func() {
		select {
		case <-stop:
			restore()
			os.Exit(130)
		case <-done:
		}
	}()
	fmt.Fprint(tty, prompt)
	line, err := bufio.NewReader(tty).ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
}

// opened keeps keys that were unlocked in this process, so that the dashboard
// asks once and not for every click. Nothing is written anywhere.
var opened struct {
	sync.Mutex
	seeds map[string][]byte
}

// seed returns the admin key in a, asking for the passphrase if it is locked.
func (a *adminState) seed() ([]byte, error) {
	if a.Sealed == nil {
		if len(a.Seed) != ed25519.SeedSize {
			return nil, errors.New("admin key file is damaged")
		}
		return a.Seed, nil
	}
	opened.Lock()
	defer opened.Unlock()
	// The network is part of the key, as it is part of the seal.
	id := string(a.Sealed.Box) + string(a.Network[:])
	if seed, ok := opened.seeds[id]; ok {
		return seed, nil
	}
	prompt := "Passphrase for the admin key: "
	for try := 0; ; try++ {
		phrase, err := askPassphrase(prompt)
		if err != nil {
			return nil, err
		}
		seed, err := a.Sealed.open(phrase, a.Network)
		if err == nil {
			keep(id, seed)
			return seed, nil
		}
		if !errors.Is(err, errPhrase) || try == 2 {
			return nil, err
		}
		prompt = "That is not the passphrase. Try again: "
	}
}

// keep remembers an unlocked key for this process. Callers hold opened.
func keep(id string, seed []byte) {
	if opened.seeds == nil {
		opened.seeds = map[string][]byte{}
	}
	opened.seeds[id] = seed
}

// lockKey puts the admin key in dir behind a passphrase, or takes it out. It
// asks for a new passphrase, twice, with ask.
func lockKey(dir node.Dir, lock bool, ask func(prompt string) (string, error)) error {
	unlock, err := dir.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	var a adminState
	if err := dir.Load(adminFile, &a); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("no admin key in %s", dir)
	} else if err != nil {
		return err
	}
	switch {
	case lock && a.Sealed != nil:
		return errors.New("the admin key already has a passphrase; take it off first to change it")
	case !lock && a.Sealed == nil:
		return errors.New("the admin key has no passphrase")
	}
	seed, err := a.seed()
	if err != nil {
		return err
	}
	if !lock {
		a.Seed, a.Sealed = seed, nil
		return dir.Save(adminFile, a)
	}
	phrase, err := ask(fmt.Sprintf("New passphrase for the admin key, at least %d characters: ", minPhrase))
	if err != nil {
		return err
	}
	if len(phrase) < minPhrase {
		return fmt.Errorf("use at least %d characters; several words are easier to type than symbols", minPhrase)
	}
	if again, err := ask("The same again: "); err != nil || again != phrase {
		return errors.Join(errors.New("the two were not the same, so nothing was changed"), err)
	}
	if a.Sealed, err = seal(seed, phrase, a.Network); err != nil {
		return err
	}
	a.Seed = nil
	if err := dir.Save(adminFile, a); err != nil {
		return err
	}
	// Whoever just chose the passphrase is not asked for it again by this
	// program.
	opened.Lock()
	keep(string(a.Sealed.Box)+string(a.Network[:]), seed)
	opened.Unlock()
	return nil
}
