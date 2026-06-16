package ebsfile

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ebs"
)

// slowEBS wraps a MockEBS and injects per-GetSnapshotBlock latency to emulate
// the real EBS direct API (~100 ms/block). It also counts fetches so tests can
// assert there is no wasted/duplicate fetching.
type slowEBS struct {
	EBSAPI
	latency time.Duration
	calls   atomic.Int64
}

func (s *slowEBS) GetSnapshotBlock(ctx context.Context, in *ebs.GetSnapshotBlockInput, opt ...func(*ebs.Options)) (*ebs.GetSnapshotBlockOutput, error) {
	s.calls.Add(1)
	if s.latency > 0 {
		time.Sleep(s.latency)
	}
	return s.EBSAPI.GetSnapshotBlock(ctx, in, opt...)
}

// syncCache is a thread-safe, unbounded cache (the prototype's stand-in for
// trivy's hashicorp/golang-lru/v2). Unbounded so the speedup test measures fetch
// parallelism, not eviction behavior.
type syncCache struct {
	mu sync.RWMutex
	m  map[string][]byte
}

func (c *syncCache) Add(key string, value []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = make(map[string][]byte)
	}
	c.m[key] = value
	return true
}

func (c *syncCache) Get(key string) ([]byte, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.m[key]
	return v, ok
}

const (
	testBlockSize = 512 * 1024
	testNumBlocks = 200 // ~100 MB volume
	testVolSize   = int64(testBlockSize) * testNumBlocks
)

// makeData returns a deterministic, position-dependent buffer so reads can be
// verified byte-for-byte.
func makeData() []byte {
	data := make([]byte, testVolSize)
	for i := range data {
		data[i] = byte(i*2654435761 + 7) // cheap mixing; position-dependent
	}
	return data
}

func openReader(t *testing.T, data []byte, latency time.Duration, opts ...Option) (*ebs.GetSnapshotBlockInput, *slowEBS, func() (n int, err error)) {
	t.Helper()
	mock := &MockEBS{
		Reader:     bytes.NewReader(data),
		BlockSize:  aws.Int32(testBlockSize),
		VolumeSize: aws.Int64(testVolSize),
	}
	slow := &slowEBS{EBSAPI: mock, latency: latency}
	cache := &syncCache{}
	sr, err := Open("snap-test", context.Background(), cache, slow, opts...)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	// Return a sequential-scan closure that reads the whole volume in 4 KB
	// chunks, mimicking the ext4 walker's read granularity.
	return nil, slow, func() (int, error) {
		buf := make([]byte, 4096)
		total := 0
		for off := int64(0); off < testVolSize; off += int64(len(buf)) {
			n, err := sr.ReadAt(buf, off)
			total += n
			if err != nil {
				return total, err
			}
		}
		return total, nil
	}
}

// TestPrefetchCorrectness verifies prefetching never changes the bytes returned,
// across block-aligned, cross-block, partial, and tail reads.
func TestPrefetchCorrectness(t *testing.T) {
	data := makeData()
	mock := &MockEBS{
		Reader:     bytes.NewReader(data),
		BlockSize:  aws.Int32(testBlockSize),
		VolumeSize: aws.Int64(testVolSize),
	}
	slow := &slowEBS{EBSAPI: mock}
	sr, err := Open("snap-test", context.Background(), &syncCache{}, slow, WithPrefetch(32, 16))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	cases := []struct {
		off, length int64
	}{
		{0, 100},                          // start, partial block
		{testBlockSize - 10, 50},          // straddles block 0/1
		{testBlockSize * 3, testBlockSize}, // exactly one block, mid-volume
		{testBlockSize*5 + 123, 200000},   // unaligned, multi-block
		{testVolSize - 4096, 4096},        // tail
	}
	for _, c := range cases {
		buf := make([]byte, c.length)
		n, err := sr.ReadAt(buf, c.off)
		if err != nil {
			t.Fatalf("ReadAt(off=%d,len=%d): %v", c.off, c.length, err)
		}
		if !bytes.Equal(buf[:n], data[c.off:c.off+int64(n)]) {
			t.Fatalf("ReadAt(off=%d,len=%d): bytes mismatch", c.off, c.length)
		}
	}
}

// TestPrefetchSpeedup measures a full sequential scan serial vs. prefetched, and
// asserts prefetch is materially faster while fetching each block exactly once.
func TestPrefetchSpeedup(t *testing.T) {
	const latency = 3 * time.Millisecond // emulated per-block GetSnapshotBlock cost
	data := makeData()

	// Serial baseline (today's behavior: no prefetch).
	_, slowSerial, scanSerial := openReader(t, data, latency)
	start := time.Now()
	if _, err := scanSerial(); err != nil {
		t.Fatalf("serial scan: %v", err)
	}
	serialDur := time.Since(start)

	// Prefetch: window 32 blocks, 16 concurrent fetches.
	_, slowPrefetch, scanPrefetch := openReader(t, data, latency, WithPrefetch(32, 16))
	start = time.Now()
	if _, err := scanPrefetch(); err != nil {
		t.Fatalf("prefetch scan: %v", err)
	}
	prefetchDur := time.Since(start)

	speedup := float64(serialDur) / float64(prefetchDur)
	t.Logf("serial=%v  prefetch=%v  speedup=%.1fx", serialDur, prefetchDur, speedup)
	t.Logf("GetSnapshotBlock calls: serial=%d  prefetch=%d  (blocks=%d)",
		slowSerial.calls.Load(), slowPrefetch.calls.Load(), testNumBlocks)

	// No wasted fetches: every allocated block fetched exactly once in both modes.
	if got := slowSerial.calls.Load(); got != testNumBlocks {
		t.Errorf("serial fetched %d blocks, want %d", got, testNumBlocks)
	}
	if got := slowPrefetch.calls.Load(); got != testNumBlocks {
		t.Errorf("prefetch fetched %d blocks, want %d (duplicate/wasted fetches!)", got, testNumBlocks)
	}
	if speedup < 3.0 {
		t.Errorf("expected >=3x speedup, got %.1fx", speedup)
	}
}
