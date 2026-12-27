package filter

import (
	"container/list"
	"time"
)

// table is a map with expiry and a size limit. When full it drops the entry
// unused for longest, so new traffic always works.
type table[K comparable, V any] struct {
	max   int
	items map[K]*list.Element
	order list.List // most recently used first
}

type item[K comparable, V any] struct {
	key K
	val V
	end time.Time
}

func newTable[K comparable, V any](max int) *table[K, V] {
	return &table[K, V]{max: max, items: map[K]*list.Element{}}
}

func (t *table[K, V]) get(k K, now time.Time) (v V, ok bool) {
	e := t.items[k]
	if e == nil {
		return v, false
	}
	i := e.Value.(*item[K, V])
	if !now.Before(i.end) {
		t.order.Remove(e)
		delete(t.items, k)
		return v, false
	}
	return i.val, true
}

func (t *table[K, V]) put(k K, v V, end time.Time) {
	if e := t.items[k]; e != nil {
		i := e.Value.(*item[K, V])
		i.val, i.end = v, end
		t.order.MoveToFront(e)
		return
	}
	if len(t.items) >= t.max {
		e := t.order.Back()
		delete(t.items, e.Value.(*item[K, V]).key)
		t.order.Remove(e)
	}
	t.items[k] = t.order.PushFront(&item[K, V]{k, v, end})
}
