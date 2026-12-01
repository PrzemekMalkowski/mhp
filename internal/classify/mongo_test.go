package classify

import (
	"strings"
	"testing"
)

func TestMongo(t *testing.T) {
	c, err := NewFor("", "mongodb")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ stack, want string }{
		{"start_thread ; __thread_run ; __evict_thread_run ; __evict_page ; __wt_evict ; __wt_reconcile ; __wti_rec_split ; __rec_split_write.constprop.0 ; __wt_memdup ; malloc ; tcmalloc::tcmalloc_internal::alloc_small_sampled_hooks_or_perthread", "WiredTiger · eviction & reconciliation"},
		{"mongo::write_ops_exec::insertBatchAndHandleErrors ; mongo::WiredTigerRecordStore::_insertRecords ; mongo::wiredTigerCursorInsert ; __curfile_insert ; __wt_btcur_insert ; __wt_row_modify ; __wt_calloc ; TCMallocInternalCalloc ; tcmalloc::tcmalloc_internal::alloc_small_sampled_hooks_or_perthread", "WiredTiger · cache: updates & inserts"},
		{"mongo::CollectionScan::doWork ; mongo::WiredTigerRecordStoreCursor::next ; __curfile_next ; __wt_btcur_next ; __tree_walk_internal ; __wt_page_in_func ; __page_read ; __wt_blkcache_read ; __wt_buf_grow_worker ; __realloc_func ; realloc", "WiredTiger · cache: pages"},
		{"mongo::WiredTigerRecoveryUnit::_txnClose ; __session_commit_transaction ; __wt_txn_commit ; __wt_log_write ; __wt_scr_alloc_func ; __wt_buf_grow_worker ; __realloc_func ; realloc", "WiredTiger · journal (log)"},
		{"mongo::repl::OplogApplierImpl::_applyOplogBatch ; mongo::BSONObjBuilder::append ; mongo::_BufBuilder::grow_reallocate ; mongo::mongoRealloc ; realloc", "Replication"},
		{"mongo::transport::SessionWorkflow::Impl::_doOneIteration ; mongo::Message::Message ; mongo::SharedBuffer::allocate ; mongo::mongoMalloc ; malloc", "Network"},
		{"mongo::PlanExecutorImpl::getNext ; mongo::SortStage::doWork ; mongo::SortExecutor::add ; std::vector::_M_realloc_insert ; operator new", "Query · sort & group spill"},
		{"mongo::IndexBuildsCoordinator::_runIndexBuild ; mongo::MultiIndexBlock::insertAllDocumentsInCollection ; mongo::CollectionScan::doWork ; __wt_page_in_func ; malloc", "IndexBuilds"},
	} {
		st := strings.Split(tc.stack, " ; ")
		sub := c.Subsystem(st)
		if got := c.Full(st, sub); got != tc.want {
			t.Errorf("%s:\n got %q, want %q", tc.stack, got, tc.want)
		}
	}
	for _, s := range [][]string{{NotSampled, NotSampledWTCache}, {NotSampled, NotSampledOther}} {
		t.Logf("%v -> %s", s, c.Full(s, c.Subsystem(s)))
	}
}
