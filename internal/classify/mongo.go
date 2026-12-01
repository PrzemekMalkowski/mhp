package classify

// MongoDB (mongod 8.x): WiredTiger and the server's own layers. tcmalloc samples carry stacks of up to 64 frames,
// leaf first: the allocator's frames, WiredTiger's allocation wrappers, the C++ library's containers and BSON
// buffer growth are skipped, so the first frame of the code that wanted the memory decides.

const mongoSkip = `^(malloc|calloc|realloc|free|posix_memalign|aligned_alloc|memalign|mmap|munmap|_Znw|_Zna|_Zdl|_Zda|operator new|operator delete|__libc_|\[unknown|\[anon mmap\]|\[fault|` +
	`tcmalloc::|TCMallocInternal|` +
	`__wt_(calloc|malloc|realloc|realloc_noclear|realloc_aligned|memdup|strndup|strdup|buf_grow_worker|buf_init|buf_set|buf_setstr|buf_fmt|buf_catfmt|buf_extend|scr_alloc_func|buf_grow|calloc_def|malloc_def)\b|__realloc_func|__wt_strndup|` +
	`std::|__gnu_cxx::|absl::(lts_[0-9]+::)?(container_internal|InlinedVector|inlined_vector_internal|node_hash|flat_hash|btree)|boost::container|` +
	`mongo::(_?BufBuilder|BasicBufBuilder|_BufBuilder|SharedBuffer|SharedBufferAllocator|UniqueBuffer|ConstSharedBuffer|BSONObjBuilder|BSONArrayBuilder|BSONObjBuilderBase|BSONObjBuilderValueStream|StringBuilder|StringBuilderImpl|mongoMalloc|mongoRealloc|mongoFree|BSONObj::getOwned|BSONObj::copy|BSONElement::wrap|make_intrusive|RefCountable|SharedBufferFragment))`

var mongoRules = []Rule{
	// context first: what runs inside a background job or an index build belongs to it wherever it allocates
	{Match: `^mongo::(IndexBuildsCoordinator|MultiIndexBlock|IndexBuildInterceptor|IndexBulkBuilder|.*BulkBuilder|SorterFileStats|index_builds)`, Subsystem: "IndexBuilds", Anywhere: true},
	{Match: `^(js::|JS_|JS::|mongo::mozjs::|mongo::JSThread|mongo::Scope::|mongo::ScriptEngine)`, Subsystem: "JavaScript", Anywhere: true},
	{Match: `^mongo::(repl::|ReplicationCoordinator|OplogApplier|OplogFetcher|OplogBuffer|OplogWriter|BackgroundSync|InitialSyncer|RollbackImpl|ReplSetConfig|TopologyCoordinator|ReplicationRecovery|oplog_)`, Subsystem: "Replication", Anywhere: true},
	{Match: `^mongo::(FTDC|ftdc|.*FTDC)`, Subsystem: "Diagnostics", Anywhere: true},

	// the nearest frame decides
	{Match: `^(__wt|__wti|__rec_|__evict|__curfile|__curstat|__cursor|__session_|__conn_|__tree_walk|__page_|__split|__btree|__checkpoint|__ckpt|__txn|__log_|__hs_|__block|__blkcache|__schema|__create|__sweep|__capacity|__meta|__cell|__col_|__row_|__bm_|__bt_|__posix|__chunkcache|__live_restore|__prefetch|__ovfl|__inmem|__cache_|__statlog|__verify|__las|__drop|__rename|__truncate|__compact|__backup|__wt_|wiredtiger_)`, Subsystem: "WiredTiger"},
	{Match: `(?i)(openssl|ssl_|^SSL|CRYPTO_|EVP_|ossl_|^mongo::(crypto::|SSLManager|.*SSL|.*TLS))`, Subsystem: "TLS"},
	{Match: `^mongo::(AuthorizationManager|AuthorizationSession|AuthorizationRouter|auth::|User::|UserCache|SaslServer|.*SASL|.*Sasl|.*SCRAM|scram::|AuthzManager|AuthenticationSession|RoleGraph)`, Subsystem: "Auth"},
	{Match: `^mongo::(sharding|ShardingState|CatalogCache|ChunkManager|ShardRegistry|Balancer|MigrationSource|MigrationDestination|MigrationChunkCloner|CollectionShardingRuntime|CollectionShardingState|ShardServer|RangeDeleter|resharding|ReshardingCoordinator|ShardVersion|DatabaseShardingState|ShardingCatalog|.*ShardingRuntime|Grid::|ShardFiltering|ScopedCollectionFilter|ConfigServer|ChunkSplitter)`, Subsystem: "Sharding"},
	{Match: `^mongo::(SessionCatalog|TransactionParticipant|TransactionRouter|LogicalSession|.*SessionCache|txn_|RetryableWrites|TxnResources|TransactionResources|SessionTxnRecord|MongoDSessionCatalog|ObservableSession|OperationSessionInfo)`, Subsystem: "Sessions & transactions"},
	{Match: `^mongo::(sbe::|stage_builder|PlanExecutor|PlanStage|.*Stage::|CollectionScan|IndexScan|FetchStage|.*Executor::|CanonicalQuery|QueryPlanner|QuerySolution|Pipeline|DocumentSource|Expression|ExpressionContext|Matcher|MatchExpression|.*Accumulator|Sorter|sorter::|Projection|projection_|query_|find_|FindCommon|optimizer::|cost_based|PlanCache|SbePlanCache|plan_cache|PlanYield|PlanRanker|MultiPlanner|CachedPlanner|ClassicRuntimePlanner|ce::|key_string::|ExclusionNode|InclusionNode|ProjectionNode|timeseries::|CursorManager|ClientCursor|ClusterCursor|getMore|RouterExec|AggregationRequest|aggregation_|LiteParsed|DepsTracker|BtreeAccessMethod|SortedDataIndexAccessMethod|IndexAccessMethod|KeyGen|BtreeKeyGenerator|Document|MutableDocument|Value::|RecordId|WorkingSet)`, Subsystem: "Query"},
	{Match: `^mongo::(write_ops_exec|write_ops|BatchedCommand|collection_internal|UpdateDriver|update_|UpdateStage|DeleteStage|InsertStage|.*Update::|ModifierNode|UpdateNode|UpdateObjectNode|FieldRef|mutablebson::|DocumentDiff|doc_diff|OpObserver|OplogEntry|.*OpObserver)`, Subsystem: "Writes"},
	{Match: `^mongo::(CollectionCatalog|CollectionImpl|Collection::|IndexCatalog|IndexCatalogEntry|IndexDescriptor|DurableCatalog|DatabaseImpl|DatabaseHolder|ViewCatalog|catalog::|CollectionMetadata|CollectionOptions|IndexCatalogImpl|.*CatalogEntry|ConsistentCollection|CollectionPtr|CollectionAcquisition|acquireCollection|shard_role|Lock::|LockManager|LockerImpl|ResourceCatalog)`, Subsystem: "Catalog & locks"},
	{Match: `^mongo::(WiredTiger|KVEngine|StorageEngine|RecoveryUnit|RecordStore|SortedDataInterface|KVDropPendingIdentReaper|StorageInterface|Checkpointer|JournalFlusher|.*KVEngine|SnapshotManager|SpillWiredTiger)`, Subsystem: "Storage (MongoDB side)"},
	{Match: `^(mongo::transport::|mongo::Message|mongo::SessionWorkflow|mongo::ServiceEntryPoint|mongo::ServiceStateMachine|asio::|mongo::rpc::|mongo::OpMsg|mongo::executor::|mongo::NetworkInterface|mongo::ConnectionPool|mongo::DBClient|mongo::AsyncDBClient|mongo::SessionManager|mongo::Session::|mongo::.*Reactor|mongo::grpc|grpc)`, Subsystem: "Network"},
	{Match: `^mongo::(CommandHelpers|.*Cmd[A-Z]|Command::|CommandInvocation|.*Invocation::|ServiceEntryPointCommon|ExecCommandDatabase|.*runCommand|CommandRegistry|OperationContext|CurOp|ServiceContext|Client::|ClientMetadata)`, Subsystem: "Commands"},
	{Match: `^mongo::(logv2::|log_|LogDomain|.*ServerStatus|.*serverStatus|Top::|.*StatsCollector|.*Metrics|otel::|.*Diagnostic|ProfileFilter|SlowOp|.*Histogram|TimerStats|Counter64|MetricTree|.*Telemetry|query_stats|QueryStats)|^opentelemetry`, Subsystem: "Diagnostics"},
}

var mongoAreas = []Rule{
	// WiredTiger: background work by context, then the nearest frame
	{Subsystem: "WiredTiger", Area: "eviction & reconciliation", Match: `^(__evict|__wt_evict|__wt_reconcile|__wti_rec|__rec_|__wt_rec_)`, Anywhere: true},
	{Subsystem: "WiredTiger", Area: "checkpoint", Match: `^(__checkpoint|__wt_checkpoint|__wt_txn_checkpoint|__ckpt|__wti_checkpoint)`, Anywhere: true},
	{Subsystem: "WiredTiger", Area: "history store", Match: `^(__wt_hs|__hs_|__wti_hs)`, Anywhere: true},
	{Subsystem: "WiredTiger", Area: "cache: updates & inserts", Match: `^(__wt_row_modify|__wt_col_modify|__wt_update_alloc|__wt_upd_alloc|__wt_row_insert_alloc|__wt_insert_serial|__wt_update_serial|__wt_modify|__wt_row_ikey|__wt_txn_modify|__wti_row_modify|__wt_update_obsolete)`},
	{Subsystem: "WiredTiger", Area: "cache: pages", Match: `^(__wt_page_in_func|__page_read|__wt_blkcache_read|__wt_bt_read|__wti_page_inmem|__wt_page_inmem|__wt_page_alloc|__split_|__wt_split|__wt_multi_to_ref|__wti_page|__inmem_|__wt_row_leaf|__wt_page_modify_init|__wt_page_modify_alloc|__wt_ovfl|__wti_ovfl)`},
	{Subsystem: "WiredTiger", Area: "journal (log)", Match: `^(__wt_log|__log_|__wt_logop|__wt_txn_log|__wti_log|__logmgr)`},
	{Subsystem: "WiredTiger", Area: "transactions & snapshots", Match: `^(__wt_txn|__txn_|__wti_txn)`},
	{Subsystem: "WiredTiger", Area: "sessions & cursors", Match: `^(__wt_open_session|__session_|__conn_open_session|__wt_curfile|__curfile|__wt_cursor|__cursor|__wt_session|__curstat|__wt_curstat)`},
	{Subsystem: "WiredTiger", Area: "schema & data handles", Match: `^(__wt_schema|__schema|__wt_conn_dhandle|__conn_dhandle|__wt_session_get_dhandle|__wt_meta|__meta|__wt_stat_dsrc|__create|__wt_btree|__btree|__wt_conn_btree)`},
	{Subsystem: "WiredTiger", Area: "block manager & I/O", Match: `^(__wt_block|__block|__wt_bm|__bm_|__wt_blkcache|__blkcache|__posix|__wt_fs|__wt_chunkcache|__chunkcache)`},

	{Subsystem: "Query", Area: "plan cache", Match: `^mongo::(PlanCache|SbePlanCache|plan_cache|sbe::PlanCache|.*PlanCacheEntry|PlanCacheKey)`, Anywhere: true},
	{Subsystem: "Query", Area: "sort & group spill", Match: `^mongo::(Sorter|sorter::|SortStage|SortExecutor|SortKeyGenerator|sbe::SortStage|sbe::HashAggStage|DocumentSourceSort|DocumentSourceGroup|.*Spill)`, Anywhere: true},
	{Subsystem: "Query", Area: "aggregation", Match: `^mongo::(Pipeline|DocumentSource|.*Accumulator|AggregationRequest|aggregation_|LiteParsed)`, Anywhere: true},
	{Subsystem: "Query", Area: "SBE execution", Match: `^mongo::(sbe::|stage_builder)`},
	{Subsystem: "Query", Area: "cursors", Match: `^mongo::(CursorManager|ClientCursor|ClusterCursor|getMore)`},
	{Subsystem: "Query", Area: "planning", Match: `^mongo::(CanonicalQuery|QueryPlanner|QuerySolution|MultiPlanner|CachedPlanner|PlanRanker|ClassicRuntimePlanner|optimizer::|cost_based|ce::|MatchExpression|Matcher|Expression|Projection|projection_|ExclusionNode|InclusionNode|ProjectionNode)`},
	{Subsystem: "Query", Area: "classic execution", Match: `^mongo::`},
}

// mongoDefaults is the built-in rule set for mongod.
func mongoDefaults() []Rule { return append(append([]Rule(nil), mongoRules...), mongoAreas...) }
