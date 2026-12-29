package agg

import (
	"cmp"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"

	"github.com/PrzemekMalkowski/mhp/internal/cols"
	"github.com/PrzemekMalkowski/mhp/internal/model"
)

// Packed holds a Dump's Ticks and Entries by column. The timeline is nearly all of an offline copy, and as a list of
// records it compresses badly: a tick's records come in map order, with the key spelled out in each. Here every
// (stack, thread, kind) has its records together, in tick order, and each value is stored as its difference from what
// the values before it predict, which for most is 0: see recCols.
type Packed struct {
	Ticks   cols.JSON // []packedTick
	Recs    recCols
	Entries entryCols
}

type packedTick struct {
	T         int64
	End, Peak map[string]int64
}

// recCols: the first four columns have one value per key, the others one per record.
type recCols struct {
	Kind, SID, TID []byte // SID and TID as the difference from the previous key's
	Count          []byte // records of the key
	Tick           []byte // ticks since the key's previous record
	N              []byte
	Max            []byte // minus the stack's previous Max (0 expected when N is 0)
	Alloc          []byte // minus N times the last weight of a sample seen with this Max: a sample's weight follows from its size
	Free           []byte // minus Alloc, as most memory is freed within the tick (page faults: minus 0)
}

type entryCols struct {
	Kind, SID, TID         []byte
	Live, AllocCum, Growth []byte
}

type recKey struct {
	kind     model.Kind
	sid, tid int32
}

func (a recKey) compare(b recKey) int {
	return cmp.Or(cmp.Compare(a.kind, b.kind), cmp.Compare(a.sid, b.sid), cmp.Compare(a.tid, b.tid))
}

func putInt(b *[]byte, v int64)   { *b = binary.AppendVarint(*b, v) }
func putUint(b *[]byte, v uint64) { *b = binary.AppendUvarint(*b, v) }

// predictor holds what the packing and unpacking sides both know from the records before.
type predictor struct {
	key  recKey
	max  int64              // the stack's last Max
	unit map[unitKey]*int64 // weight of one sample
	// the last one looked up: a key's records mostly have the same Max
	last  unitKey
	lastU *int64
}

type unitKey struct {
	kind model.Kind
	max  int64
}

func (p *predictor) next(k recKey) {
	if k.sid != p.key.sid || k.kind != p.key.kind {
		p.max = 0
	}
	p.key = k
}

func (p *predictor) maxFor(n int64) int64 {
	if n == 0 {
		return 0
	}
	return p.max
}

func (p *predictor) weight(max int64) *int64 {
	k := unitKey{p.key.kind, max}
	if p.lastU != nil && k == p.last {
		return p.lastU
	}
	u := p.unit[k]
	if u == nil {
		u = new(int64)
		p.unit[k] = u
	}
	p.last, p.lastU = k, u
	return u
}

func (p *predictor) alloc(n, max int64) int64 {
	if n == 0 {
		return 0
	}
	return n * *p.weight(max)
}

func (p *predictor) free(alloc int64) int64 {
	if p.key.kind == model.KindFault {
		return 0
	}
	return alloc
}

func (p *predictor) seen(n, max, alloc int64) {
	if n == 0 {
		return
	}
	p.max = max
	if u := p.weight(max); alloc != n**u && alloc%n == 0 {
		*u = alloc / n
	}
}

// Pack stores d.Ticks and d.Entries by column. The order of a tick's records and of the entries is not kept (it is
// that of a map).
func (d *Dump) Pack() (*Packed, error) {
	p := &Packed{}
	heads := make([]packedTick, len(d.Ticks))
	total := 0
	for i, t := range d.Ticks {
		heads[i] = packedTick{T: t.T, End: t.End, Peak: t.Peak}
		total += len(t.Recs)
	}
	js, err := json.Marshal(heads)
	if err != nil {
		return nil, err
	}
	if p.Ticks, err = cols.SplitJSON(js); err != nil {
		return nil, err
	}

	// group the records by key: number the keys, sort them, then place each record's position in its key's run
	ids := map[recKey]int32{}
	var keys []recKey
	var count []int
	idOf := make([]int32, 0, total)
	for _, t := range d.Ticks {
		for i := range t.Recs {
			r := &t.Recs[i]
			k := recKey{r.Kind, r.SID, r.TID}
			id, ok := ids[k]
			if !ok {
				id = int32(len(keys))
				ids[k] = id
				keys, count = append(keys, k), append(count, 0)
			}
			count[id]++
			idOf = append(idOf, id)
		}
	}
	order := make([]int32, len(keys))
	for i := range order {
		order[i] = int32(i)
	}
	slices.SortFunc(order, func(a, b int32) int { return keys[a].compare(keys[b]) })
	next := make([]int, len(keys)) // where the key's next record goes
	at := 0
	for _, id := range order {
		next[id] = at
		at += count[id]
	}
	type pos struct{ tick, rec int32 }
	run := make([]pos, total)
	n := 0
	for ti, t := range d.Ticks {
		for ri := range t.Recs {
			id := idOf[n]
			n++
			run[next[id]] = pos{int32(ti), int32(ri)}
			next[id]++
		}
	}

	c := &p.Recs
	pr := predictor{unit: map[unitKey]*int64{}}
	at = 0
	for _, id := range order {
		k := keys[id]
		putUint(&c.Kind, uint64(k.kind))
		putInt(&c.SID, int64(k.sid)-int64(pr.key.sid))
		putInt(&c.TID, int64(k.tid)-int64(pr.key.tid))
		putUint(&c.Count, uint64(count[id]))
		pr.next(k)
		last := int32(-1)
		for _, ps := range run[at : at+count[id]] {
			r := &d.Ticks[ps.tick].Recs[ps.rec]
			putUint(&c.Tick, uint64(ps.tick-last))
			last = ps.tick
			putInt(&c.N, r.N)
			putInt(&c.Max, r.Max-pr.maxFor(r.N))
			putInt(&c.Alloc, r.Alloc-pr.alloc(r.N, r.Max))
			putInt(&c.Free, r.Free-pr.free(r.Alloc))
			pr.seen(r.N, r.Max, r.Alloc)
		}
		at += count[id]
	}

	es := slices.Clone(d.Entries)
	slices.SortFunc(es, func(a, b DumpEntry) int {
		return recKey{a.Kind, a.SID, a.TID}.compare(recKey{b.Kind, b.SID, b.TID})
	})
	var prev DumpEntry
	for _, e := range es {
		putUint(&p.Entries.Kind, uint64(e.Kind))
		putInt(&p.Entries.SID, int64(e.SID)-int64(prev.SID))
		putInt(&p.Entries.TID, int64(e.TID)-int64(prev.TID))
		putInt(&p.Entries.Live, e.Live)
		putInt(&p.Entries.AllocCum, e.AllocCum)
		putInt(&p.Entries.Growth, e.Growth)
		prev = e
	}
	return p, nil
}

var errPacked = errors.New("damaged timeline")

// Unpack sets d.Ticks and d.Entries from p.
func (d *Dump) Unpack(p *Packed) error {
	js, err := p.Ticks.Join()
	if err != nil {
		return err
	}
	var heads []packedTick
	if err := json.Unmarshal(js, &heads); err != nil {
		return err
	}
	// how many records each tick has, so that they can be put in place directly
	perTick := make([]int, len(heads))
	count, tick := cols.Column{B: p.Recs.Count}, cols.Column{B: p.Recs.Tick}
	total := 0
	for count.More() {
		last := int64(-1)
		for n := count.Uint(); n > 0; n-- {
			last += int64(tick.Uint())
			if tick.Err != nil || last < 0 || last >= int64(len(heads)) {
				return errPacked
			}
			perTick[last]++
			total++
		}
	}
	recs := make([]DumpRec, total)
	d.Ticks = make([]DumpTick, len(heads))
	for i, h := range heads {
		n := perTick[i]
		d.Ticks[i] = DumpTick{T: h.T, End: h.End, Peak: h.Peak, Recs: recs[:0:n]}
		recs = recs[n:]
	}

	c := p.Recs
	kind, sid, tid := cols.Column{B: c.Kind}, cols.Column{B: c.SID}, cols.Column{B: c.TID}
	count, tick = cols.Column{B: c.Count}, cols.Column{B: c.Tick}
	nc, maxc, alloc, free := cols.Column{B: c.N}, cols.Column{B: c.Max}, cols.Column{B: c.Alloc}, cols.Column{B: c.Free}
	pr := predictor{unit: map[unitKey]*int64{}}
	for count.More() {
		k := recKey{kind: model.Kind(kind.Uint())}
		k.sid = int32(int64(pr.key.sid) + sid.Int())
		k.tid = int32(int64(pr.key.tid) + tid.Int())
		pr.next(k)
		last := int64(-1)
		for n := count.Uint(); n > 0; n-- {
			last += int64(tick.Uint()) // checked above
			to := d.Ticks[last].Recs
			to = to[:len(to)+1]
			d.Ticks[last].Recs = to
			r := &to[len(to)-1]
			r.SID, r.TID, r.Kind, r.N = k.sid, k.tid, k.kind, nc.Int()
			r.Max = pr.maxFor(r.N) + maxc.Int()
			r.Alloc = pr.alloc(r.N, r.Max) + alloc.Int()
			r.Free = pr.free(r.Alloc) + free.Int()
			pr.seen(r.N, r.Max, r.Alloc)
		}
	}
	for _, x := range []cols.Column{kind, sid, tid, count, tick, nc, maxc, alloc, free} {
		if x.Err != nil || x.More() {
			return errPacked
		}
	}

	ec := p.Entries
	kind, sid, tid = cols.Column{B: ec.Kind}, cols.Column{B: ec.SID}, cols.Column{B: ec.TID}
	live, cum, growth := cols.Column{B: ec.Live}, cols.Column{B: ec.AllocCum}, cols.Column{B: ec.Growth}
	d.Entries = nil
	var e DumpEntry
	for kind.More() {
		e = DumpEntry{Kind: model.Kind(kind.Uint()), SID: int32(int64(e.SID) + sid.Int()), TID: int32(int64(e.TID) + tid.Int()),
			Live: live.Int(), AllocCum: cum.Int(), Growth: growth.Int()}
		d.Entries = append(d.Entries, e)
	}
	for _, x := range []cols.Column{kind, sid, tid, live, cum, growth} {
		if x.Err != nil || x.More() {
			return errPacked
		}
	}
	return nil
}
