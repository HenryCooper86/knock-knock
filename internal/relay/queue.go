package relay

import (
	"sync"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

const (
	perKey = 128
	total  = 512
)

// Queue holds outgoing frames and serves each key in turn, so one busy device
// cannot crowd out the others. Overflow is dropped, which TCP inside the
// tunnel treats as congestion.
type Queue struct {
	mu    sync.Mutex
	byKey map[trust.Key][]Frame
	turns []trust.Key // keys with frames waiting, next first
	n     int
	ready chan struct{}
}

// NewQueue returns an empty queue.
func NewQueue() *Queue {
	return &Queue{byKey: map[trust.Key][]Frame{}, ready: make(chan struct{}, 1)}
}

// Push adds a frame to key's share. Keepalives always fit.
func (q *Queue) Push(key trust.Key, f Frame) {
	q.mu.Lock()
	defer q.mu.Unlock()
	mine := q.byKey[key]
	if f.Key.IsZero() {
		if len(mine) >= perKey {
			return
		}
	} else if len(mine) >= perKey || q.n >= total && len(mine) > 0 || q.n >= 2*total {
		return
	}
	if len(mine) == 0 {
		q.turns = append(q.turns, key)
	}
	q.byKey[key] = append(mine, f)
	q.n++
	select {
	case q.ready <- struct{}{}:
	default:
	}
}

func (q *Queue) pop() (f Frame, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.turns) == 0 {
		return f, false
	}
	k := q.turns[0]
	q.turns = q.turns[1:]
	fs := q.byKey[k]
	f = fs[0]
	fs[0] = Frame{} // release the packet
	if fs = fs[1:]; len(fs) == 0 {
		delete(q.byKey, k)
	} else {
		q.byKey[k] = fs
		q.turns = append(q.turns, k)
	}
	q.n--
	return f, true
}

// Clear drops everything.
func (q *Queue) Clear() {
	q.mu.Lock()
	defer q.mu.Unlock()
	clear(q.byKey)
	q.turns, q.n = nil, 0
}
