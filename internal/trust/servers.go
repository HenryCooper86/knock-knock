package trust

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"regexp"
	"slices"
	"strconv"
)

// Server is one control server.
type Server struct {
	Addr string `json:"addr"` // host:port
	Key  Key    `json:"key"`
}

// Servers replaces the list of control servers. Devices use only these, and the
// servers accept only each other.
type Servers struct {
	List []Server `json:"list"`
}

// MaxServers bounds the list. More servers would not make a network safer.
const MaxServers = 5

// ErrNewer means an admin signed an entry that this version cannot read.
var ErrNewer = errors.New("needs a newer version of knock-knock; update it on this computer")

var hostRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)

// ValidAddr reports whether s is a host:port that fits in a link.
func ValidAddr(s string) bool {
	host, port, err := net.SplitHostPort(s)
	n, perr := strconv.Atoi(port)
	return err == nil && perr == nil && n > 0 && n < 1<<16 && strconv.Itoa(n) == port && hostRE.MatchString(host)
}

// CheckServers reports what is wrong with a list, if anything.
func CheckServers(list []Server) error {
	if len(list) == 0 || len(list) > MaxServers {
		return errors.New("a network needs 1 to 5 servers")
	}
	for i, s := range list {
		if !ValidAddr(s.Addr) || s.Key.IsZero() {
			return errors.New("invalid server address or key")
		}
		if slices.ContainsFunc(list[:i], func(x Server) bool { return x.Addr == s.Addr || x.Key == s.Key }) {
			return errors.New("the same server is listed twice")
		}
	}
	return nil
}

// Servers returns the control servers an admin listed. It is empty if the
// network still has only the one it was created on.
func (l *Log) Servers() []Server { return slices.Clone(l.servers) }

// WasServer returns the last address of a server that is or was on the list.
func (l *Log) WasServer(k Key) (addr string, ok bool) { addr, ok = l.wasServer[k]; return }

// ServersEntry returns the entry that set the current list.
func (l *Log) ServersEntry() Signed { return l.serversEntry }

func (l *Log) SignServers(admin ed25519.PrivateKey, list []Server) (Signed, error) {
	return l.signNext(admin, payload{Servers: &Servers{List: list}})
}

// OpenServers reads a list outside its log, for a server that is new or was away
// while the others changed. It returns the entry's position: a later one
// replaces an earlier one.
func OpenServers(genesis, entry Signed) (seq uint64, list []Server, err error) {
	g, err := Load(EntryHash(genesis), []Signed{genesis})
	if err != nil {
		return 0, nil, err
	}
	var p payload
	if err := decodeStrict(entry.Payload, &p); err != nil {
		return 0, nil, err
	}
	if p.Servers == nil || p.bodies() != 1 || p.Seq == 0 || !g.IsAdmin(p.Signer) {
		return 0, nil, errors.New("not a list of servers from an admin")
	}
	if err := entry.verify(domainEntry, p.Signer); err != nil {
		return 0, nil, err
	}
	return p.Seq, p.Servers.List, CheckServers(p.Servers.List)
}

// Contains reports whether the entry with this hash is in the log.
func (l *Log) Contains(h Hash) bool { return slices.Contains(l.hashes, h) }

// Peek returns the position that e claims, without checking anything else, and
// whether this version can read e.
func Peek(e Signed) (seq uint64, readable bool) {
	var p struct {
		Seq uint64 `json:"seq"`
	}
	json.Unmarshal(e.Payload, &p)
	return p.Seq, decodeStrict(e.Payload, new(payload)) == nil
}

// newer reports whether an admin really signed e as the next entry, although
// this version cannot read it.
func (l *Log) newer(e Signed) bool {
	var p struct {
		Seq    uint64 `json:"seq"`
		Prev   Hash   `json:"prev"`
		Signer Key    `json:"signer"`
	}
	return json.Unmarshal(e.Payload, &p) == nil && len(l.entries) > 0 && p.Seq == uint64(len(l.entries)) &&
		p.Prev == l.head && l.IsAdmin(p.Signer) && e.verify(domainEntry, p.Signer) == nil
}
