package classify

import "testing"

func TestBefore(t *testing.T) {
	c, _ := New("")
	for _, x := range []struct{ label, full string }{
		{"[memory/innodb/buf_buf_pool]", "InnoDB · buffer pool"},
		{"[memory/innodb/log_buffer_memory]", "InnoDB · redo log"},
		{"[memory/innodb/lock0lock]", "InnoDB · lock system"},
		{"[memory/innodb/os0event]", "InnoDB · threads & latches"},
		{"[memory/innodb/adaptive hash index]", "InnoDB · adaptive hash index"},
		{"[memory/innodb/mem0mem]", "InnoDB · other"},
		{"[memory/sql/THD::main_mem_root]", "SQL"},
		{"[memory/sql/Log_event]", "Replication"},
		{"[memory/mysys/KEY_CACHE]", "MyISAM"},
		{"[memory/temptable/physical_ram]", "TempTable"},
		{"[memory/mysqld_openssl/openssl_malloc]", "TLS"},
		{"[memory/vio/read_buffer]", "Network"},
		{"[memory/csv/row]", "other"},
		{BeforeNoHeader, Unlabelled},
		{BeforeNotInstrumented, Unlabelled},
		{"[P_S memory key 77]", Unlabelled},
	} {
		st := []string{BeforeAttach, x.label}
		if got := c.Full(st, c.Subsystem(st)); got != x.full {
			t.Errorf("%s: %q, want %q", x.label, got, x.full)
		}
	}
	// a real stack with a frame of that name is not one
	if c.Subsystem([]string{"start_thread", "[memory/innodb/buf_buf_pool]"}) == "InnoDB" {
		t.Error("pseudo-frame classified outside a before-attach stack")
	}
}
