package classify

import (
	"regexp"
	"strings"
)

// Memory found by the heap scan at attach (watch -inject) has no call stack. Its stacks are two pseudo-frames:
// BeforeAttach, then what the block is: "[memory/innodb/buf_buf_pool]" (its Performance Schema instrument, read
// from the header MySQL's allocators put in front of it) or one of the labels below.
const (
	BeforeAttach          = "[before attach]"
	BeforeAttachThread    = "before attach"
	BeforeNoHeader        = "[no header: plain malloc / new, libraries]"
	BeforeNoHeaderMapped  = "[no header, own mapping: large malloc / new, Performance Schema buffers]"
	BeforeNotInstrumented = "[server header, not instrumented]"
	// MongoDB: what tcmalloc holds for mongod beyond its samples (serverStatus totals minus the samples), split by
	// WiredTiger's own cache size. Live memory without stacks, like the heap scan's.
	NotSampled        = "[not sampled]"
	NotSampledThread  = "not sampled"
	NotSampledWTCache = "[WiredTiger cache (serverStatus)]"
	NotSampledOther   = "[other: tcmalloc's allocated bytes (serverStatus) minus the samples]"
	// Unlabelled is the sub-system of blocks without an instrument.
	Unlabelled = "unlabelled (before attach)"
)

// IsBefore reports whether a root-first stack is a pseudo-stack of live memory without a call stack: the heap scan's,
// or MongoDB's not-sampled memory.
func IsBefore(stack []string) bool {
	return len(stack) >= 2 && (stack[0] == BeforeAttach || stack[0] == NotSampled)
}

// beforeArea maps a heap-scan pseudo-stack to a sub-system and sub-area by the instrument's name.
func beforeArea(stack []string) (string, string) {
	switch stack[1] {
	case NotSampledWTCache:
		return "WiredTiger", "cache"
	case NotSampledOther:
		return "not sampled", ""
	}
	name := strings.TrimSuffix(strings.TrimPrefix(stack[1], "["), "]")
	cat, inst, ok := strings.Cut(strings.TrimPrefix(name, "memory/"), "/")
	if !ok || !strings.HasPrefix(name, "memory/") {
		return Unlabelled, ""
	}
	switch {
	case cat == "innodb":
		for _, r := range innodbEvents {
			if r.re.MatchString(inst) {
				return "InnoDB", r.area
			}
		}
		return "InnoDB", "other"
	case cat == "sql" && replEvent.MatchString(inst):
		return "Replication", ""
	case cat == "sql":
		return "SQL", ""
	case cat == "performance_schema":
		return "PerformanceSchema", ""
	case cat == "temptable":
		return "TempTable", ""
	case cat == "memory":
		return "MEMORY", ""
	case cat == "myisam", cat == "myisammrg", cat == "mysys" && inst == "KEY_CACHE":
		return "MyISAM", ""
	case cat == "mysqld_openssl", cat == "vio" && strings.HasPrefix(inst, "ssl"), cat == "client" && strings.Contains(inst, "SSL"):
		return "TLS", ""
	case cat == "vio", cat == "client":
		return "Network", ""
	case cat == "rocksdb":
		return "RocksDB", ""
	case strings.Contains(cat, "audit_log"):
		return "AuditLog", ""
	case strings.HasPrefix(cat, "group_rpl"), strings.HasPrefix(cat, "rpl_"), strings.Contains(cat, "replication"):
		return "Replication", ""
	}
	return "other", ""
}

var replEvent = regexp.MustCompile(`(?i)binlog|relay|rpl|gtid|log_event|master|slave|replica|source_info|mts`)

type eventArea struct {
	re   *regexp.Regexp
	area string
}

// innodbEvents: InnoDB's instruments (mostly named after the source file, "lock0lock") to the sub-areas the stack
// rules use. First match wins.
var innodbEvents = func() []eventArea {
	l := []struct{ m, area string }{
		{`^(adaptive hash index|btr0sea|ha0ha)$`, "adaptive hash index"},
		{`^(buf0dblwr)$`, "doublewrite buffer"},
		{`^(buf_buf_pool|buf0buf|buf0buddy|buf0lru|buf0flu|buf0rea|buf0types|buf|buf0checksum|buf0stats|buf_stat_per_index_t)$`, "buffer pool"},
		{`^(log|mtr|ut0link_buf$|log and page archiver)`, "redo log"},
		{`^(recv|log0recv)`, "crash recovery"},
		{`^lock`, "lock system"},
		{`^(trx0purge|row0purge)$`, "purge"},
		{`^(trx0undo|trx0rseg|trx0roll|row0undo|row0uins|row0umod|undo::)`, "undo"},
		{`^row0vers$`, "MVCC old row versions"},
		{`^(trx|read0|trx_sys)`, "transactions & read views"},
		{`^(dict|dd_)`, "data dictionary cache"},
		{`^(fts|ha0storage$)`, "full-text search"},
		{`^(ddl|row0merge$|row0log$|row_log_buf$|handler0alter$|row0import$)`, "DDL & index builds"},
		{`^ibuf`, "change buffer"},
		{`^(row0sel|row0ext|row0mysql|row0row)$`, "row reads"},
		{`^(row0ins|row0upd)$`, "row writes"},
		{`^(fil|fsp|os0file|file$|clone$)`, "tablespaces & file I/O"},
		{`^(os0event|os0thread|sync|ib0mutex|ut0mutex|srv0conc|os0once|os0atomic)`, "threads & latches"},
		{`^(btr|page|rem0|rec$|gis0|lob0)`, "B-tree operations"},
	}
	out := make([]eventArea, len(l))
	for i, r := range l {
		out[i] = eventArea{regexp.MustCompile(r.m), r.area}
	}
	return out
}()
