package passive

import (
	"encoding/binary"
	"time"
)

// The monitor owns these transient prefixes. No stream data goes to storage.
type fragmentKey struct {
	webKey
	connection string
}
type fragment struct {
	prefix []byte
	next   uint32
	until  time.Time
}

func (a *Applications) prefix(k fragmentKey, offset int, b []byte, seq uint32, t time.Time) string {
	if a.pending == nil {
		a.pending = make(map[fragmentKey]fragment)
	}
	if !t.Before(a.sweepAt) {
		for id, v := range a.pending {
			if !t.Before(v.until) {
				delete(a.pending, id)
			}
		}
		a.sweepAt = t.Add(time.Second)
	}
	f := a.pending[k]
	if k.connection == "" && offset < 0 {
		if !t.Before(f.until) || seq != f.next {
			return ""
		}
		offset = len(f.prefix)
	}
	if offset == 0 {
		delete(a.pending, k)
		if len(a.pending) >= 128 {
			return ""
		}
		f = fragment{until: t.Add(3 * time.Second)}
	}
	if offset < 0 || offset != len(f.prefix) || !t.Before(f.until) || len(b) == 0 || offset+len(b) > 4096 {
		return ""
	}
	f.prefix = append(f.prefix, b...)
	f.next = seq + uint32(len(b))
	data := f.prefix
	if k.connection != "" {
		data = append([]byte{22, 3, 3, byte(len(data) >> 8), byte(len(data))}, data...)
	}
	name := helloName(data)
	if name != "" || len(data) >= 5 && len(data) >= 5+int(binary.BigEndian.Uint16(data[3:])) && k.connection == "" {
		delete(a.pending, k)
	} else {
		a.pending[k] = f
	}
	return name
}
func (a *Applications) tlsPart(id webKey, b []byte, seq uint32, t time.Time) string {
	offset := -1
	if len(b) >= 6 && b[0] == 22 && b[1] == 3 && b[5] == 1 {
		offset = 0
	}
	return a.prefix(fragmentKey{id, ""}, offset, b, seq, t)
}

// PendingPrefix is a fast path for the single monitor goroutine. Sequence
// and connection matching remain in prefix, including expiry and size limits.
func (o *Observer) PendingPrefix() bool {
	if d, ok := o.Directory.(interface{ Applications() *Applications }); ok {
		a := d.Applications()
		return a != nil && len(a.pending) > 0
	}
	return false
}
