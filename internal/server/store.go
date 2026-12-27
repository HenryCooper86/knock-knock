package server

import (
	"encoding/binary"
	"encoding/json"

	"github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"
)

var (
	bucketRaftLog  = []byte("raft_log")
	bucketRaftMeta = []byte("raft_meta")
)

// raftStore keeps Raft's own log and votes in the server's database. Every
// write is on disk before it returns, which Raft depends on.
type raftStore struct{ db *bolt.DB }

func index(i uint64) []byte { return binary.BigEndian.AppendUint64(nil, i) }

func (s raftStore) edge(first bool) (i uint64, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketRaftLog).Cursor()
		k, _ := c.Last()
		if first {
			k, _ = c.First()
		}
		if k != nil {
			i = binary.BigEndian.Uint64(k)
		}
		return nil
	})
	return
}

func (s raftStore) FirstIndex() (uint64, error) { return s.edge(true) }
func (s raftStore) LastIndex() (uint64, error)  { return s.edge(false) }

func (s raftStore) GetLog(i uint64, l *raft.Log) error {
	return s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketRaftLog).Get(index(i))
		if v == nil {
			return raft.ErrLogNotFound
		}
		*l = raft.Log{}
		return json.Unmarshal(v, l)
	})
}

func (s raftStore) StoreLog(l *raft.Log) error { return s.StoreLogs([]*raft.Log{l}) }

func (s raftStore) StoreLogs(ls []*raft.Log) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		for _, l := range ls {
			v, err := json.Marshal(l)
			if err == nil {
				err = tx.Bucket(bucketRaftLog).Put(index(l.Index), v)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (s raftStore) DeleteRange(from, to uint64) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketRaftLog)
		var old [][]byte // deleting while a cursor moves can skip keys
		c := b.Cursor()
		for k, _ := c.Seek(index(from)); k != nil && binary.BigEndian.Uint64(k) <= to; k, _ = c.Next() {
			old = append(old, append([]byte(nil), k...))
		}
		for _, k := range old {
			if err := b.Delete(k); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s raftStore) Set(k, v []byte) error {
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketRaftMeta).Put(k, v) })
}

func (s raftStore) Get(k []byte) (v []byte, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		v = append(v, tx.Bucket(bucketRaftMeta).Get(k)...)
		return nil
	})
	return
}

func (s raftStore) SetUint64(k []byte, v uint64) error { return s.Set(k, index(v)) }

func (s raftStore) GetUint64(k []byte) (uint64, error) {
	v, err := s.Get(k)
	if len(v) != 8 {
		return 0, err
	}
	return binary.BigEndian.Uint64(v), err
}
