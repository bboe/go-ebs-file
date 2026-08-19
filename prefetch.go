package ebsfile

import (
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"
)

// Option configures a File opened via Open.
type Option func(*File)

// WithPrefetch enables concurrent read-ahead.
//
// window is the maximum number of EBS blocks to fetch ahead when ReadAt
// advances sequentially; concurrency bounds the number of in-flight
// GetSnapshotBlock calls (including both on-demand reads and prefetches).
//
// The serial bottleneck this addresses: trivy's filesystem walker reads small,
// block-sized chunks one at a time, so each EBS block (512 KB) is fetched with a
// blocking ~100 ms GetSnapshotBlock round-trip, single file. Prefetching the
// next blocks across `concurrency` workers turns that serial latency into
// parallel fetches for the common sequential-read case (file contents,
// inode/extent tables).
//
// The read-ahead strategy (flat window vs. sequential-run gate vs. adaptive
// window) and all of its tuning knobs can be overridden at runtime via
// EBS_PREFETCH_* environment variables; see applyEnvOverrides. This lets a
// single binary benchmark several strategies without a rebuild.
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

// envInt reads an integer environment variable. ok is false when unset or
// unparseable, so callers keep their existing value.
func envInt(name string) (int, bool) {
	raw, ok := os.LookupEnv(name)
	if !ok {
		return 0, false
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false
	}
	return value, true
}

// applyEnvOverrides lets EBS_PREFETCH_* environment variables override the
// strategy chosen via WithPrefetch, so one binary can sweep configurations:
//
//	EBS_PREFETCH_DISABLE=1      behave exactly like stock (1 in-flight, no read-ahead)
//	EBS_PREFETCH_WINDOW=N       max blocks to read ahead (0 disables read-ahead)
//	EBS_PREFETCH_CONCURRENCY=N  max in-flight GetSnapshotBlock calls
//	EBS_PREFETCH_GATE=K         only read ahead after K consecutive sequential blocks
//	EBS_PREFETCH_ADAPTIVE=1     grow the window with the sequential run length (cap = WINDOW)
//	EBS_PREFETCH_STATS=1        log fetch/over-fetch counters to stderr while scanning
func (f *File) applyEnvOverrides() {
	if value, ok := envInt("EBS_PREFETCH_DISABLE"); ok && value != 0 {
		f.prefetchWindow = 0
		f.prefetchGate = 0
		f.prefetchAdaptive = false
		f.sem = make(chan struct{}, 1)
		return
	}
	if value, ok := envInt("EBS_PREFETCH_WINDOW"); ok && value >= 0 {
		f.prefetchWindow = value
	}
	if value, ok := envInt("EBS_PREFETCH_CONCURRENCY"); ok && value >= 1 {
		f.sem = make(chan struct{}, value)
	}
	if value, ok := envInt("EBS_PREFETCH_GATE"); ok && value >= 0 {
		f.prefetchGate = int32(value)
	}
	if value, ok := envInt("EBS_PREFETCH_ADAPTIVE"); ok {
		f.prefetchAdaptive = value != 0
	}
	if value, ok := envInt("EBS_PREFETCH_STATS"); ok {
		f.stats = value != 0
	}
}

// startStats logs cumulative fetch counters every few seconds (opt-in via
// EBS_PREFETCH_STATS). demand = blocks the walker actually asked for; prefetch =
// blocks read ahead speculatively. A high prefetch:demand ratio is over-fetch.
func (f *File) startStats() {
	if !f.stats {
		return
	}
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-f.ctx.Done():
				f.logStats("final")
				return
			case <-ticker.C:
				f.logStats("tick")
			}
		}
	}()
}

func (f *File) logStats(tag string) {
	demand := f.demandFetches.Load()
	prefetch := f.prefetchFetches.Load()
	used := f.prefetchUsed.Load()
	var wastePct float64
	if prefetch > 0 {
		wastePct = 100 * float64(prefetch-used) / float64(prefetch)
	}
	fmt.Fprintf(os.Stderr,
		"[ebs-prefetch %s] demand_blk=%d prefetch_blk=%d prefetch_used=%d waste=%.0f%% total_MB=%.0f\n",
		tag, demand, prefetch, used, wastePct,
		float64(demand+prefetch)*float64(f.blockSize)/1e6)
}

// getBlock returns a block's bytes, fetching it via GetSnapshotBlock on a cache
// miss. It is safe for concurrent use: the cache is assumed thread-safe (trivy
// injects hashicorp/golang-lru/v2), the AWS client is thread-safe, blockTable is
// read-only after Open, and singleflight collapses duplicate concurrent fetches
// of the same block (so an on-demand read and a prefetch never fetch it twice).
//
// prefetch distinguishes speculative read-ahead from a demand read so stats can
// measure over-fetch. When a demand read consumes a block a prefetch already
// loaded, it is counted as "used" read-ahead.
func (f *File) getBlock(index int32, token string, prefetch bool) ([]byte, error) {
	key := cacheKey(int64(index))
	if buf, ok := f.cache.Get(key); ok {
		if !prefetch && f.stats && f.markUsed(index) {
			f.prefetchUsed.Add(1)
		}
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
		if f.stats {
			if prefetch {
				f.prefetchFetches.Add(1)
				f.markPrefetched(index)
			} else {
				f.demandFetches.Add(1)
			}
		}
		return buf, nil
	})
}

// markPrefetched / markUsed track which block indices were loaded by read-ahead
// and later consumed by a demand read, to compute over-fetch waste. Guarded by a
// mutex; only active when stats are enabled.
func (f *File) markPrefetched(index int32) {
	f.fetchMu.Lock()
	if f.prefetched == nil {
		f.prefetched = make(map[int32]bool)
	}
	f.prefetched[index] = true
	f.fetchMu.Unlock()
}

func (f *File) markUsed(index int32) bool {
	f.fetchMu.Lock()
	defer f.fetchMu.Unlock()
	if f.prefetched[index] {
		delete(f.prefetched, index)
		return true
	}
	return false
}

// prefetchAhead asynchronously fetches blocks after index. It fires only when
// ReadAt advances to a new block (sequential access), so a file scan slides the
// window forward one block per 512 KB rather than re-issuing prefetches for
// every 4 KB sub-read.
//
// Strategy knobs (see applyEnvOverrides):
//   - prefetchGate K: don't read ahead until K consecutive sequential blocks —
//     suppresses speculative fetches during the scattered metadata walk where
//     read-ahead is almost always wasted.
//   - prefetchAdaptive: grow the effective window with the sequential run length
//     (capped at prefetchWindow) — tiny waste on short runs, full speedup on
//     long file-content reads.
func (f *File) prefetchAhead(index int32) {
	if f.prefetchWindow <= 0 {
		return
	}
	prev := f.lastIndex.Swap(index)
	if prev == index {
		return // same block (sub-block re-read) — already prefetched from here
	}

	// Track the current sequential run. A +1 advance extends it; any jump
	// resets it to a fresh run of length 1.
	var run int32
	if index == prev+1 {
		run = f.seqRun.Add(1)
	} else {
		f.seqRun.Store(1)
		run = 1
	}

	// Gate: stay quiet until the walker has demonstrated a sequential stream.
	if f.prefetchGate > 0 && run < f.prefetchGate {
		return
	}

	window := f.prefetchWindow
	if f.prefetchAdaptive {
		// Ramp the window up with the run length so short runs barely over-fetch.
		if int(run) < window {
			window = int(run)
		}
	}

	for i := int32(1); i <= int32(window); i++ {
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
			_, _ = f.getBlock(idx, token, true)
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
