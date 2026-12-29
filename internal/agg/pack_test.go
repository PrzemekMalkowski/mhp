package agg

import (
	"math"
	"math/rand"
	"reflect"
	"slices"
	"testing"

	"github.com/PrzemekMalkowski/mhp/internal/model"
)

// sorted puts the records and entries in key order: Pack does not keep a map's order.
func sorted(d *Dump) *Dump {
	for _, t := range d.Ticks {
		slices.SortStableFunc(t.Recs, func(a, b DumpRec) int {
			return recKey{a.Kind, a.SID, a.TID}.compare(recKey{b.Kind, b.SID, b.TID})
		})
	}
	slices.SortStableFunc(d.Entries, func(a, b DumpEntry) int {
		return recKey{a.Kind, a.SID, a.TID}.compare(recKey{b.Kind, b.SID, b.TID})
	})
	return d
}

func TestPack(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	odd := []int64{0, 1, -1, 4096, 262204, math.MaxInt64, math.MinInt64} // whatever the values, they must survive
	d := &Dump{}
	for i := 0; i < 300; i++ {
		tk := DumpTick{T: int64(i) * 1000, End: map[string]int64{"": int64(i), "InnoDB · buffer pool": 5}, Recs: []DumpRec{}}
		if i%3 == 0 {
			tk.Peak = map[string]int64{"SQL": int64(i)}
		}
		for sid := int32(0); sid < 20; sid++ {
			for tid := int32(-1); tid < 3; tid++ {
				for kind := model.KindHeap; kind <= model.KindBefore; kind++ {
					r := DumpRec{SID: sid, TID: tid * 70000, Kind: kind}
					switch rnd.Intn(6) {
					case 0: // regular: n samples of one size, freed in the tick
						r.N, r.Max = 1+rnd.Int63n(9), 120*int64(1+sid%2)
						r.Alloc = r.N * (262144 + r.Max/2)
						r.Free = r.Alloc
					case 1: // frees only
						r.Free = rnd.Int63n(1 << 30)
					case 2:
						r.N, r.Max, r.Alloc, r.Free = odd[rnd.Intn(len(odd))], odd[rnd.Intn(len(odd))], odd[rnd.Intn(len(odd))], odd[rnd.Intn(len(odd))]
					default:
						continue
					}
					tk.Recs = append(tk.Recs, r)
				}
			}
		}
		rnd.Shuffle(len(tk.Recs), func(a, b int) { tk.Recs[a], tk.Recs[b] = tk.Recs[b], tk.Recs[a] })
		d.Ticks = append(d.Ticks, tk)
	}
	d.Ticks[7].Recs = []DumpRec{}
	for i := 0; i < 500; i++ {
		d.Entries = append(d.Entries, DumpEntry{SID: rnd.Int31n(50), TID: int32(i) - 1, Kind: model.Kind(i % 3),
			Live: rnd.Int63(), AllocCum: rnd.Int63(), Growth: -rnd.Int63()})
	}
	p, err := d.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got := &Dump{}
	if err := got.Unpack(p); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, sorted(d)) {
		t.Error("unpacked dump differs")
	}

	// a damaged copy gives an error, not a panic
	for _, cut := range []func(p *Packed){
		func(p *Packed) { p.Recs.Tick = p.Recs.Tick[:9] },
		func(p *Packed) { p.Recs.Free = p.Recs.Free[:9] },
		func(p *Packed) { p.Recs.Kind = nil },
		func(p *Packed) { p.Recs.Tick = append([]byte{0}, p.Recs.Tick...) },
		func(p *Packed) { p.Entries.Growth = nil },
	} {
		q := *p
		cut(&q)
		if err := new(Dump).Unpack(&q); err == nil {
			t.Error("damaged columns were accepted")
		}
	}

	empty := &Dump{}
	if p, err = empty.Pack(); err != nil {
		t.Fatal(err)
	}
	if err := empty.Unpack(p); err != nil || len(empty.Ticks) != 0 || len(empty.Entries) != 0 {
		t.Errorf("empty dump: %v", err)
	}
}
