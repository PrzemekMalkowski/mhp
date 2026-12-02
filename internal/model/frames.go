package model

import "regexp"

// AllocFrame matches allocator frames: malloc and its wrappers in the servers (my_malloc, ut::, InnoDB's mem_heap_*
// memory heaps, MEM_ROOT is left alone: its callers differ per use), tcmalloc, WiredTiger and MongoDB. The frame
// below them is the code that wanted the memory. Mirrored by WRT in internal/web/static/index.html.
var AllocFrame = regexp.MustCompile(`^(_int_malloc|_int_realloc|__libc_malloc|malloc|calloc|realloc|free|posix_memalign|aligned_alloc|memalign|operator new|operator delete|my_malloc|my_realloc|my_raw_malloc|my_raw_realloc|my_internal_malloc|my_internal_realloc|my_memdup|my_strdup|my_once_alloc|__libc_|ut::detail::|ut::.*(alloc|new)|mem_heap_|\[anon mmap\]|std::__new_allocator|std::allocator|Stateful_allocator|Ut_allocator|tcmalloc::|TCMallocInternal|__wt_(calloc|malloc|realloc|realloc_noclear|memdup|strndup|buf_grow_worker|scr_alloc_func)\b|__realloc_func|mongo::mongoMalloc|mongo::mongoRealloc)`)
