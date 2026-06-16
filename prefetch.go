package ebsfile

import "sync"

// Option configures a File opened via Open.
type Option func(*File)

// WithPrefetch enables concurrent read-ahead.
//
// window is how many EBS blocks to fetch ahead when ReadAt advances
// sequentially; concurrency bounds the number of in-flight GetSnapshotBlock
// calls (including both on-demand reads and prefetches).
//
// The serial bottleneck this addresses: trivy's filesystem walker reads small,
// block-sized chunks one at a time, so each EBS block (512 KB) is fetched with a
// blocking ~100 ms GetSnapshotBlock round-trip, single file. Prefetching the
// next `window` blocks across `concurrency` workers turns that serial latency
// into parallel fetches for the common sequential-read case (file contents,
// inode/extent tables).
func WithPrefetch(window, concurrency int) Option {
	return func(f *File) {
		if window < 0 {
			window = 0
		}
		if concurrency < 1 {
			concurrency = 1
		}
		f.prefetchWindow = window
		f.sem = make(chan struct{}, concurrency)
	}
}

// getBlock returns a block's bytes, fetching it via GetSnapshotBlock on a cache
// miss. It is safe for concurrent use: the cache is assumed thread-safe (trivy
// injects hashicorp/golang-lru/v2), the AWS client is thread-safe, blockTable is
// read-only after Open, and singleflight collapses duplicate concurrent fetches
// of the same block (so an on-demand read and a prefetch never fetch it twice).
func (f *File) getBlock(index int32, token string) ([]byte, error) {
	key := cacheKey(int64(index))
	if buf, ok := f.cache.Get(key); ok {
		return buf, nil
	}
	return f.group.Do(key, func() ([]byte, error) {
		// Re-check the cache now that we hold the flight for this key; a
		// concurrent fetch may have populated it while we waited.
		if buf, ok := f.cache.Get(key); ok {
			return buf, nil
		}
		f.sem <- struct{}{}
		defer func() { <-f.sem }()

		buf, err := f.read(index, token)
		if err != nil {
			return nil, err
		}
		f.cache.Add(key, buf)
		return buf, nil
	})
}

// prefetchAhead asynchronously fetches the next prefetchWindow allocated blocks
// after index. It fires only when ReadAt advances to a new block (sequential
// access), so a file scan slides the window forward one block per 512 KB rather
// than re-issuing prefetches for every 4 KB sub-read.
func (f *File) prefetchAhead(index int32) {
	if f.prefetchWindow <= 0 {
		return
	}
	if f.lastIndex.Swap(index) == index {
		return // already prefetched from this block
	}
	for i := int32(1); i <= int32(f.prefetchWindow); i++ {
		idx := index + i
		token, ok := f.blockTable[idx]
		if !ok {
			continue // unallocated hole — nothing to fetch
		}
		if _, ok := f.cache.Get(cacheKey(int64(idx))); ok {
			continue // already cached
		}
		go func(idx int32, token string) {
			// Best-effort: populate the cache. A real read that needs this
			// block will surface any error itself.
			_, _ = f.getBlock(idx, token)
		}(idx, token)
	}
}

// flightGroup is a minimal singleflight specialized to []byte, so the prototype
// stays dependency-free. It ensures only one GetSnapshotBlock is in flight per
// block key; concurrent callers for the same key share the single result.
type flightGroup struct {
	mu sync.Mutex
	m  map[string]*flightCall
}

type flightCall struct {
	wg  sync.WaitGroup
	val []byte
	err error
}

func (g *flightGroup) Do(key string, fn func() ([]byte, error)) ([]byte, error) {
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*flightCall)
	}
	if c, ok := g.m[key]; ok {
		g.mu.Unlock()
		c.wg.Wait()
		return c.val, c.err
	}
	c := new(flightCall)
	c.wg.Add(1)
	g.m[key] = c
	g.mu.Unlock()

	c.val, c.err = fn()
	c.wg.Done()

	g.mu.Lock()
	delete(g.m, key)
	g.mu.Unlock()
	return c.val, c.err
}
