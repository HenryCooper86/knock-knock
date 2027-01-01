// Package node is the device side: saved state, enrollment and the agent that
// keeps WireGuard in step with the verified log.
package node

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// Identity is a device's private state. It never leaves the device.
type Identity struct {
	// The servers in the link this device joined with. A list in the log
	// replaces them.
	Server    string         `json:"server"`
	ServerKey trust.Key      `json:"server_key"`
	Others    []trust.Server `json:"other_servers,omitempty"`

	Network   trust.Hash `json:"network"`
	Name      string     `json:"name"`
	Seed      []byte     `json:"seed"`
	WireGuard []byte     `json:"wireguard"`
	// Operator is the non-root user allowed to read status, or -1.
	Operator int `json:"operator"`
}

// NewIdentity generates fresh keys.
func NewIdentity() Identity {
	wg, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return Identity{Seed: trust.NewSigningKey().Seed(), WireGuard: wg.Bytes(), Operator: -1}
}

func (i Identity) valid() error {
	if len(i.Seed) != ed25519.SeedSize || len(i.WireGuard) != 32 {
		return errors.New("identity file is damaged")
	}
	return nil
}

func (i Identity) servers() []trust.Server {
	return append([]trust.Server{{Addr: i.Server, Key: i.ServerKey}}, i.Others...)
}

func (i *Identity) setServers(list []trust.Server) {
	i.Server, i.ServerKey, i.Others = list[0].Addr, list[0].Key, list[1:]
}

// Key is the device's signing key.
func (i Identity) Key() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(i.Seed) }

// ID is the device's public identity.
func (i Identity) ID() trust.Key { return trust.PublicKey(i.Key()) }

func (i Identity) joinRequest() (trust.Signed, error) {
	wg, err := ecdh.X25519().NewPrivateKey(i.WireGuard)
	if err != nil {
		return trust.Signed{}, err
	}
	return trust.SignJoin(i.Key(), trust.JoinRequest{
		Network: i.Network, Name: i.Name, WireGuard: trust.Key(wg.PublicKey().Bytes()),
	})
}

// Dir stores state as private JSON files.
type Dir string

const (
	fileIdentity  = "identity.json"
	fileLog       = "log.json"
	fileEndpoints = "endpoints.json"
)

// Save replaces a file atomically, so a crash leaves the old or new version.
func (d Dir) Save(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := d.make(); err != nil {
		return err
	}
	f, err := os.CreateTemp(string(d), "."+name+"-*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := replace(f.Name(), filepath.Join(string(d), name)); err != nil {
		return err
	}
	return syncDir(string(d))
}

// make creates the directory for its owner alone. One that is there already
// is left as it is, if it is this program's to use.
func (d Dir) make() error { return mkdir(string(d)) }

// Lock stops two processes creating keys in the same directory, where the
// second would overwrite the first. The lock ends with unlock or the process.
func (d Dir) Lock() (unlock func(), err error) { return d.lock("lock") }

// LockService stops two commands changing the service that runs this device.
func (d Dir) LockService() (unlock func(), err error) { return d.lock("service.lock") }

// LockLog waits for its turn to change the saved log.
func (d Dir) LockLog(ctx context.Context) (unlock func(), err error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for {
		if unlock, err = d.lock("log.lock"); !errors.Is(err, errLocked) {
			return unlock, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (d Dir) lock(name string) (unlock func(), err error) {
	if err := d.make(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(string(d), name), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("another knk command is using %s: %w", string(d), err)
	}
	return func() { f.Close() }, nil
}

// Load reads a file. It returns fs.ErrNotExist if there is none.
func (d Dir) Load(name string, v any) error {
	p := filepath.Join(string(d), name)
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	return nil
}

// LoadIdentity reads the device identity.
func (d Dir) LoadIdentity() (i Identity, err error) {
	if err := owned(string(d)); err != nil && !missing(err) {
		return i, err
	}
	if err = d.Load(fileIdentity, &i); err == nil {
		err = i.valid()
	}
	return i, err
}

// LoadLog reads and re-verifies the saved log.
func (d Dir) LoadLog(id trust.Hash) (*trust.Log, error) {
	var entries []trust.Signed
	if err := d.Load(fileLog, &entries); err != nil {
		return nil, err
	}
	l, err := trust.Load(id, entries)
	if err != nil {
		return nil, fmt.Errorf("saved log: %w", err)
	}
	return l, nil
}

// SaveLog writes the log.
func (d Dir) SaveLog(l *trust.Log) error { return d.Save(fileLog, l.Since(0)) }

func missing(err error) bool { return errors.Is(err, fs.ErrNotExist) }
