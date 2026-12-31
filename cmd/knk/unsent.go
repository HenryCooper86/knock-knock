package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// This computer signs one entry for each position of the log, and no second
// one. A server that held two could show devices different histories, and could
// get the second by saying that the first was refused. So its word for what
// became of an entry is not enough: only the log is. An entry is saved before
// it is sent, and stays saved until the log says that it was made or that
// something else took its place. A person can give it up, knowing what that means.

// unsentFile holds the last entry that this computer signed, until the log
// shows what became of it.
const unsentFile = "unsent.json"

// held means that a change was signed and may have reached a server, but is
// not known to be made.
type held struct{ err error }

func (h *held) Error() string {
	return fmt.Sprintf("%v\n\nThe change is signed and may still be made, so this computer keeps it and signs nothing else in its place.\nTo send it again, repeat it or run 'knk retry'. To give it up, run 'knk retry --give-up'. The dashboard has both under Needs attention.", h.err)
}
func (h *held) Unwrap() error { return h.err }

// unsettled means that a change was not signed, because an earlier one is held.
type unsettled struct {
	text string
	at   time.Time
}

func (b *unsettled) Error() string {
	return fmt.Sprintf("this was not done, because an earlier change is not settled: %q, signed on %s.\nIt may still be made. If this computer signed another in its place, a dishonest server could show devices two different histories.\nTo send it again, run 'knk retry'. To give it up, run 'knk retry --give-up'. The dashboard has both under Needs attention.", b.text, b.at.Format("2 Jan 15:04"))
}

// unsent returns the entry that this computer signed and has not settled, and
// what became of it by the log as it is known here. ok is false if there is none.
func (s *session) unsent() (e trust.Signed, fate trust.Fate, ok bool, err error) {
	if err := s.dir.Load(unsentFile, &e); errors.Is(err, fs.ErrNotExist) {
		return e, 0, false, nil
	} else if err != nil {
		return e, 0, false, err
	}
	// It may be from a key that was here before this one. Nobody here can send it.
	if by, _, err := trust.EntrySigner(e); err != nil || by != trust.PublicKey(s.key) {
		return e, 0, false, err
	}
	return e, s.log.FateOf(e), true, nil
}

// forget drops the held entry. Unless a person gave it up, the log that shows
// what became of it must be saved first, or a server could hide that again.
func (s *session) forget() error {
	if err := os.Remove(filepath.Join(string(s.dir), unsentFile)); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// submit signs one entry at a time on this computer, always on top of the
// newest log it has seen.
func (s *session) submit(ctx context.Context, sign func(*trust.Log) (trust.Signed, error)) error {
	return s.submitAfter(ctx, sign, nil)
}

// submitAfter is submit, with something to do once the entry is signed and
// before it is sent. If that fails, nothing is sent.
func (s *session) submitAfter(ctx context.Context, sign func(*trust.Log) (trust.Signed, error), before func(trust.Signed) error) error {
	unlock, err := s.dir.LockLog(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.merge(); err != nil {
		return err
	}
	e, err := s.send(ctx, sign, before)
	if err != nil {
		return err
	}
	// The log first: it is what shows that the entry is settled.
	if err := s.merge(); err != nil {
		return &held{err}
	}
	if err := s.forget(); err != nil {
		return err
	}
	// Callers go on to say that the change was made. It was not.
	if trust.Proposed(e) {
		return &waiting{trust.EntryHash(e)}
	}
	return nil
}

// send has the servers add an entry that sign makes, and returns it. Callers
// hold the log lock.
func (s *session) send(ctx context.Context, sign func(*trust.Log) (trust.Signed, error), before func(trust.Signed) error) (none trust.Signed, err error) {
	var last error
	for try := range 10 {
		if try > 0 && !sleepFor(ctx, 100*time.Millisecond) {
			break
		}
		l, err := node.Update(ctx, s.client, s.Network, s.log)
		if err != nil {
			if last != nil {
				return none, &held{err}
			}
			return none, err
		}
		s.log = l
		old, fate, holds, err := s.unsent()
		if err != nil {
			return none, err
		}
		if holds && fate == trust.Apart {
			return none, errForked
		}
		if holds && fate != trust.Open {
			if last != nil && fate == trust.Made {
				return old, nil // the server said no, and added it all the same
			}
			if err := s.merge(); err != nil {
				return none, err
			}
			if err := s.forget(); err != nil {
				return none, err
			}
			// Whoever made it was told only that it is not clear.
			if last == nil && fate == trust.Made {
				fmt.Fprintf(os.Stderr, "An earlier change was made after all: %s.\n", s.log.InWords(old))
			} else if last == nil {
				fmt.Fprintf(os.Stderr, "An earlier change was not made, because another came first: %s.\n", s.log.InWords(old))
			}
			holds = false
		}
		e, err := sign(s.log)
		if err == nil {
			err = keepsChecks(s.log, e)
		}
		submit := s.client.Submit
		switch {
		case holds && (err != nil || !trust.SameChange(old, e)):
			_, at, _ := trust.EntrySigner(old)
			return none, &unsettled{s.log.InWords(old), at}
		case holds:
			e, submit = old, s.client.SubmitAgain
		case err != nil:
			return none, err
		default:
			if err := s.client.CheckClock(); err != nil {
				return none, err
			}
		}
		if before != nil {
			if err := before(e); err != nil {
				return none, err
			}
		}
		if !holds {
			if err := s.dir.Save(unsentFile, e); err != nil {
				return none, err
			}
		}
		if last = node.Send(ctx, submit, e); last == nil {
			if err := s.log.Append(e); err != nil {
				return none, &held{err}
			}
			return e, nil
		}
		// Someone else was first, or so the server says. The log will tell.
		if !api.IsStatus(last, http.StatusConflict) {
			break
		}
	}
	if api.Unclear(last) {
		last = fmt.Errorf("it is not clear whether this change was made: %w", last)
	}
	return none, &held{last}
}

// retryCommand settles a change that was signed and never confirmed.
func retryCommand(ctx context.Context, fset *flag.FlagSet) func([]string) error {
	giveUp := fset.Bool("give-up", false, "stop keeping the change")
	yes := fset.Bool("yes", false, "do not ask")
	return func([]string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		if *giveUp && !*yes {
			if e, fate, ok, err := s.unsent(); err != nil {
				return err
			} else if ok && fate == trust.Open {
				if err := confirm(fmt.Sprintf("This is given up: %s.\n%s Give it up?", s.log.InWords(e), giveUpMeans)); err != nil {
					return err
				}
			}
		}
		said, err := s.retry(ctx, *giveUp)
		if err == nil {
			fmt.Println(said)
		}
		return err
	}
}

const giveUpMeans = "A server that has it can still add it. One that is dishonest could keep it and show some devices a different history; devices warn when they notice."

// retry sends the held change again, or gives it up, and says how it ended.
func (s *session) retry(ctx context.Context, giveUp bool) (string, error) {
	e, fate, ok, err := s.unsent()
	if err != nil {
		return "", err
	}
	if !ok {
		return "No change is waiting to be sent again.", nil
	}
	text := s.log.InWords(e)
	if fate == trust.Apart && !giveUp {
		return "", errForked
	}
	if fate == trust.Open && !giveUp {
		err := s.submit(ctx, func(*trust.Log) (trust.Signed, error) { return e, nil })
		if err != nil {
			return "", err
		}
		return "It is made now: " + text + ".", nil
	}
	unlock, err := s.dir.LockLog(ctx)
	if err != nil {
		return "", err
	}
	defer unlock()
	if err := s.merge(); err != nil {
		return "", err
	}
	if err := s.forget(); err != nil {
		return "", err
	}
	switch fate {
	case trust.Made:
		return "It was made already: " + text + ".", nil
	case trust.Lost:
		return "It was not made, because another change came first: " + text + ". Repeat it if you still want it.", nil
	}
	return "Given up: " + text + ".", nil
}
