package web

import (
	"encoding/gob"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/PrzemekMalkowski/mhp/internal/agg"
	"github.com/PrzemekMalkowski/mhp/internal/cols"
	"github.com/PrzemekMalkowski/mhp/internal/live"
	"github.com/PrzemekMalkowski/mhp/internal/sym"
	"github.com/klauspost/compress/zstd"
)

// An offline copy is the UI page plus a Snapshot of everything its requests read: the view history (chart,
// tables), the aggregator's stacks and timeline (time ranges, Explore, reports), report metadata and the source
// locations of the frames. The page runs this package compiled to WebAssembly (cmd/mhpwasm) on the restored
// state, so every query gives the same answer as the live mhp.

const snapshotVersion = 3 // 2: zstd instead of gzip; 3: by column (each page carries its own reader, so older pages still open)

type Snapshot struct {
	Version int
	Created int64  // unix ms
	Info    []byte // /info JSON
	History []byte // /history JSON
	Meta    [][2]string
	Repos   *SourceRepos
	Sources map[string]sym.SourceLoc
	Agg     *agg.Dump
}

// SourceBudget bounds the time spent resolving source locations (one llvm-symbolizer query per new function).
var SourceBudget = 20 * time.Second

// Snapshot captures the server's current state.
func (s *Server) Snapshot() (*Snapshot, error) {
	sn, info, err := s.snapshotState()
	if err != nil {
		return nil, err
	}
	return sn, s.finishSnapshot(sn, info)
}

// snapshotState captures what the copy shows (aggregator, view history, metadata): fast, so a peak copy holds the
// moment it was taken for. finishSnapshot adds the source locations, which can take seconds.
func (s *Server) snapshotState() (*Snapshot, map[string]any, error) {
	if s.Dump == nil {
		return nil, nil, fmt.Errorf("no aggregator to export")
	}
	sn := &Snapshot{Version: snapshotVersion, Created: time.Now().UnixMilli(), Repos: s.Repos, Agg: s.Dump(),
		Sources: map[string]sym.SourceLoc{}}
	var err error
	if sn.History, err = json.Marshal(s.Hub.History()); err != nil {
		return nil, nil, err
	}
	info := map[string]any{}
	if s.Info != nil {
		if m, ok := s.Info().(map[string]any); ok {
			info = m
		}
	}
	if s.Meta != nil {
		sn.Meta = s.Meta()
	}
	return sn, info, nil
}

func (s *Server) finishSnapshot(sn *Snapshot, info map[string]any) (err error) {
	if s.Source != nil {
		deadline := time.Now().Add(SourceBudget)
		for _, f := range sn.Agg.Frames {
			if time.Now().After(deadline) {
				info["offline_sources_cut"] = true
				break
			}
			if loc, ok := s.Source(f); ok {
				sn.Sources[f] = loc
			}
		}
	}
	sn.Info, err = json.Marshal(info)
	return err
}

// wire is what a snapshot is stored as: the parts that grow with the recording's length (view history, timeline) by
// column, the rest as it is.
type wire struct {
	Snapshot // without History, Agg.Ticks and Agg.Entries
	Views    cols.JSON
	Packed   *agg.Packed
}

// Encode writes the snapshot as zstd-compressed gob, by column: 1.7 to 6 times smaller than the plain
// structs, in about the same time, as zstd gets much less to read. One encoder goroutine: copies are taken
// next to the traced process.
func (sn *Snapshot) Encode(w io.Writer) error {
	x := wire{Snapshot: *sn}
	var err error
	if x.Views, err = cols.SplitJSON(sn.History); err != nil {
		return err
	}
	x.History = nil
	if sn.Agg != nil {
		if x.Packed, err = sn.Agg.Pack(); err != nil {
			return err
		}
		a := *sn.Agg // not the caller's
		a.Ticks, a.Entries = nil, nil
		x.Agg = &a
	}
	z, err := zstd.NewWriter(w, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return err
	}
	if err := gob.NewEncoder(z).Encode(&x); err != nil {
		z.Close()
		return err
	}
	return z.Close()
}

func DecodeSnapshot(r io.Reader) (*Snapshot, error) {
	z, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer z.Close()
	var x wire
	if err := gob.NewDecoder(z).Decode(&x); err != nil {
		return nil, err
	}
	sn := x.Snapshot
	if sn.Version != snapshotVersion {
		return nil, fmt.Errorf("snapshot version %d, this page reads %d", sn.Version, snapshotVersion)
	}
	if sn.History, err = x.Views.Join(); err != nil {
		return nil, err
	}
	if x.Packed != nil {
		if sn.Agg == nil { // gob leaves out an empty struct
			sn.Agg = &agg.Dump{}
		}
		if err := sn.Agg.Unpack(x.Packed); err != nil {
			return nil, err
		}
	}
	return &sn, nil
}

// OfflineServer serves a Snapshot: the same handlers, backed by the restored state, with no tracer and no live
// events.
func OfflineServer(sn *Snapshot) (*Server, error) {
	var views []live.View
	if err := json.Unmarshal(sn.History, &views); err != nil {
		return nil, err
	}
	hub := live.NewHub(max(2, len(views)))
	for _, v := range views {
		hub.Publish(v)
	}
	info := map[string]any{}
	if err := json.Unmarshal(sn.Info, &info); err != nil {
		return nil, err
	}
	info["tracer"], info["arenas"] = false, false
	info["offline"] = map[string]any{"created": sn.Created, "views": len(views), "ticks": len(sn.Agg.Ticks), "sources": len(sn.Sources)}
	a := agg.Restore(sn.Agg)
	meta := append([][2]string(nil), sn.Meta...)
	return &Server{Hub: hub, Folded: a.Folded, Stacks: a.Stacks, Range: a.Range, RangeThreads: a.RangeThreads,
		Meta: func() [][2]string { return meta }, Info: func() any { return info }, Repos: sn.Repos,
		Source: func(f string) (sym.SourceLoc, bool) { l, ok := sn.Sources[f]; return l, ok }}, nil
}
