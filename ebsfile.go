package ebsfile

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ebs"
	"github.com/aws/aws-sdk-go-v2/service/ebs/types"
)

var _ EBSAPI = (*MockEBS)(nil)

type MockEBS struct {
	EBSAPI

	Reader     io.ReaderAt
	BlockSize  *int32
	NextToken  *string
	VolumeSize *int64         // volume size in bytes (unlike the real EBS API which returns GiB)
	Allocated  map[int32]bool // nil means all blocks are allocated
	PageSize   int            // 0 means all blocks in a single page (no pagination)
}

func (m *MockEBS) ListSnapshotBlocks(_ context.Context, params *ebs.ListSnapshotBlocksInput, _ ...func(*ebs.Options)) (*ebs.ListSnapshotBlocksOutput, error) {
	numBlocks := int32(*m.VolumeSize / int64(*m.BlockSize))

	startIndex := int32(0)
	if params.NextToken != nil {
		if _, err := fmt.Sscanf(*params.NextToken, "token-%d", &startIndex); err != nil {
			return nil, fmt.Errorf("invalid next token %q: %w", *params.NextToken, err)
		}
	}

	pageSize := m.PageSize
	if pageSize <= 0 {
		pageSize = int(numBlocks)
	}

	var blocks []types.Block
	count := 0
	nextStart := int32(-1)
	for i := startIndex; i < numBlocks; i++ {
		if m.Allocated != nil && !m.Allocated[i] {
			continue
		}
		if count >= pageSize {
			nextStart = i
			break
		}
		blocks = append(blocks, types.Block{
			BlockIndex: aws.Int32(i),
			BlockToken: aws.String(fmt.Sprintf("block-token-%d", i)),
		})
		count++
	}

	output := &ebs.ListSnapshotBlocksOutput{
		Blocks:     blocks,
		BlockSize:  m.BlockSize, // 512 KB
		VolumeSize: m.VolumeSize,
	}
	if nextStart >= 0 {
		output.NextToken = aws.String(fmt.Sprintf("token-%d", nextStart))
	}
	return output, nil
}

func (m *MockEBS) WalkSnapshotBlocks(ctx context.Context, input *ebs.ListSnapshotBlocksInput, table map[int32]string) (*ebs.ListSnapshotBlocksOutput, map[int32]string, error) {
	output, err := m.ListSnapshotBlocks(ctx, input)
	if err != nil {
		return nil, nil, err
	}
	for _, block := range output.Blocks {
		table[*block.BlockIndex] = *block.BlockToken
	}
	if output.NextToken != nil {
		nextInput := *input
		nextInput.NextToken = output.NextToken
		return m.WalkSnapshotBlocks(ctx, &nextInput, table)
	}
	return output, table, nil
}

func (m *MockEBS) GetSnapshotBlock(_ context.Context, params *ebs.GetSnapshotBlockInput, _ ...func(*ebs.Options)) (*ebs.GetSnapshotBlockOutput, error) {
	buf := make([]byte, *m.BlockSize)

	offset := int64(*params.BlockIndex) * int64(*m.BlockSize)
	n, err := m.Reader.ReadAt(buf, offset)
	if err != nil && err != io.EOF {
		return nil, err
	}
	return &ebs.GetSnapshotBlockOutput{
		BlockData:  io.NopCloser(bytes.NewReader(buf)),
		DataLength: aws.Int32(int32(n)),
	}, nil
}

func NewMockEBS(filePath string, blockSize int32, volumeSize int64) EBSAPI {
	f, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	return &MockEBS{
		Reader:     f,
		BlockSize:  aws.Int32(blockSize),
		VolumeSize: aws.Int64(volumeSize),
	}
}

var _ EBSAPI = (*EBS)(nil)

type EBS struct {
	*ebs.Client
}

type EBSAPI interface {
	ListSnapshotBlocks(ctx context.Context, params *ebs.ListSnapshotBlocksInput, optFns ...func(*ebs.Options)) (*ebs.ListSnapshotBlocksOutput, error)
	GetSnapshotBlock(ctx context.Context, params *ebs.GetSnapshotBlockInput, optFns ...func(*ebs.Options)) (*ebs.GetSnapshotBlockOutput, error)
	WalkSnapshotBlocks(ctx context.Context, input *ebs.ListSnapshotBlocksInput, table map[int32]string) (*ebs.ListSnapshotBlocksOutput, map[int32]string, error)
}

func cacheKey(n int64) string {
	return fmt.Sprintf("ebs:%d", n)
}

type File struct {
	snapshotID string
	size       int64
	blockSize  int32
	blockTable map[int32]string

	ebsclient EBSAPI
	cache     Cache[string, []byte]
	ctx       context.Context

	// Concurrent read-ahead (opt-in via WithPrefetch). With the defaults below
	// the reader behaves exactly as before: a single in-flight GetSnapshotBlock,
	// no prefetching.
	prefetchWindow   int           // max EBS blocks to fetch ahead on sequential access
	prefetchGate     int32         // only read ahead after this many consecutive sequential blocks (0 = no gate)
	prefetchAdaptive bool          // grow the effective window with the sequential run length
	sem              chan struct{} // bounds concurrent GetSnapshotBlock calls
	group            flightGroup   // de-duplicates concurrent fetches of the same block
	lastIndex        atomic.Int32  // last block index ReadAt advanced to (for sequential detection)
	seqRun           atomic.Int32  // current consecutive-sequential-block run length

	// Over-fetch instrumentation (opt-in via EBS_PREFETCH_STATS).
	stats           bool
	demandFetches   atomic.Int64    // blocks fetched because the walker asked for them
	prefetchFetches atomic.Int64    // blocks fetched speculatively by read-ahead
	prefetchUsed    atomic.Int64    // prefetched blocks later consumed by a demand read
	fetchMu         sync.Mutex      // guards prefetched
	prefetched      map[int32]bool  // prefetched-but-not-yet-consumed block indices
}

// NewFromConfig creates a new EBS from an existing aws.Config.
func NewFromConfig(cfg aws.Config, optFns ...func(*ebs.Options)) *EBS {
	return &EBS{ebs.NewFromConfig(cfg, optFns...)}
}

func New(ctx context.Context, optFns ...func(*config.LoadOptions) error) (*EBS, error) {
	cfg, err := config.LoadDefaultConfig(ctx, optFns...)
	if err != nil {
		return nil, err
	}

	ebsClient := ebs.NewFromConfig(cfg)
	return &EBS{ebsClient}, nil
}

func (e EBS) WalkSnapshotBlocks(ctx context.Context, input *ebs.ListSnapshotBlocksInput, table map[int32]string) (*ebs.ListSnapshotBlocksOutput, map[int32]string, error) {
	output, err := e.ListSnapshotBlocks(ctx, input)
	if err != nil {
		return nil, nil, err
	}
	for _, block := range output.Blocks {
		table[*block.BlockIndex] = *block.BlockToken
	}
	if output.NextToken != nil {
		input.NextToken = output.NextToken
		return e.WalkSnapshotBlocks(ctx, input, table)
	}
	output.VolumeSize = aws.Int64(*output.VolumeSize << 30)
	return output, table, nil
}

func Open(snapID string, ctx context.Context, cache Cache[string, []byte], e EBSAPI, opts ...Option) (*io.SectionReader, error) {
	input := &ebs.ListSnapshotBlocksInput{
		SnapshotId: &snapID,
	}
	output, table, err := e.WalkSnapshotBlocks(ctx, input, make(map[int32]string))
	if err != nil {
		return nil, err
	}
	if cache == nil {
		cache = &mockCache[string, []byte]{}
	}

	f := &File{
		size:       *output.VolumeSize,
		snapshotID: snapID,
		blockSize:  *output.BlockSize,
		blockTable: table,
		cache:      cache,
		ebsclient:  e,
		ctx:        ctx,
	}
	for _, opt := range opts {
		opt(f)
	}
	f.applyEnvOverrides()
	if f.sem == nil {
		// Default: one in-flight fetch, no prefetch — identical to prior behavior.
		f.sem = make(chan struct{}, 1)
	}
	f.lastIndex.Store(-1)
	f.startStats()
	return io.NewSectionReader(f, 0, f.Size()), nil
}

func (f *File) ReadAt(p []byte, off int64) (n int, err error) {
	if off < 0 {
		return 0, fmt.Errorf("ebsfile: negative offset %d", off)
	}
	if off >= f.size {
		return 0, io.EOF
	}

	for n < len(p) && off+int64(n) < f.size {
		index, dataOffset := f.translateOffset(off + int64(n))
		readable := int(f.blockSize - dataOffset)
		remaining := len(p) - n
		if readable > remaining {
			readable = remaining
		}
		if volRemaining := int(f.size - off - int64(n)); readable > volRemaining {
			readable = volRemaining
		}

		token, ok := f.blockTable[index]
		if !ok {
			// Blocks not in blockTable are unallocated in the EBS snapshot,
			// which represent zero-filled disk regions.
			for i := 0; i < readable; i++ {
				p[n+i] = 0
			}
			n += readable
			continue
		}

		buf, gerr := f.getBlock(index, token, false)
		if gerr != nil {
			return n, gerr
		}
		if len(buf) != int(f.blockSize) {
			return n, fmt.Errorf("invalid block size: len(buf): %d != f.blockSize: %d", len(buf), f.blockSize)
		}

		// Kick off read-ahead for the blocks after this one. No-op unless
		// prefetch is enabled and we have advanced to a new block.
		f.prefetchAhead(index)

		copied := copy(p[n:], buf[dataOffset:dataOffset+int32(readable)])
		n += copied
	}

	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (f *File) Size() int64 {
	return f.size
}

func (f *File) translateOffset(offset int64) (int32, int32) {
	index := offset / int64(f.blockSize)
	dataOffset := offset % int64(f.blockSize)

	return int32(index), int32(dataOffset)
}

func (f *File) read(index int32, token string) ([]byte, error) {
	input := &ebs.GetSnapshotBlockInput{
		SnapshotId: &f.snapshotID,
		BlockIndex: &index,
		BlockToken: &token,
	}
	o, err := f.ebsclient.GetSnapshotBlock(f.ctx, input)
	if err != nil {
		return nil, err
	}
	defer o.BlockData.Close()

	buf, err := io.ReadAll(o.BlockData)
	if err != nil {
		return nil, err
	}

	return buf, nil
}
