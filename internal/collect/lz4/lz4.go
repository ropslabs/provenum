// Package lz4 reads the LZ4 frame format, as apt keeps its lists with
// Acquire::GzipIndexes (Docker's Debian images do). Only decoding; standard
// library only, since it runs inside provenum-collect.
//
// References, checked 2026-12-08: LZ4 Frame Format Description 1.6.5 and
// LZ4 Block Format Description (github.com/lz4/lz4, doc/), and the xxHash
// specification for the checksums. Supported: version 01 frames with any
// block maximum size, independent or linked blocks, block and content
// checksums (verified), content size (verified), skippable frames and
// concatenated frames. Not supported, with an error naming it: dictionaries
// (Dict-ID), the legacy frame format.
//
// Memory is bounded whatever the input claims: one compressed block and
// one decoded block (at most 4 MB each, the format's largest block size)
// plus the 64 KB window of linked blocks. The total decoded size is left to
// the caller (the collector bounds every list the same way).
package lz4

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	frameMagic     = 0x184D2204
	skippableMagic = 0x184D2A50 // to 0x184D2A5F
	legacyMagic    = 0x184C2102
	// window is how far a match of a linked block may reach back.
	window = 64 << 10
)

// ErrFormat is wrapped by every error about malformed input.
var ErrFormat = errors.New("lz4")

func formatErr(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrFormat}, a...)...)
}

// Reader decompresses an LZ4 frame stream.
type Reader struct {
	src     io.Reader
	inFrame bool
	err     error

	// The current frame's descriptor.
	indep, blockSum, contentSum, hasSize bool
	size                                 uint64
	blockMax                             int

	block []byte // compressed block buffer
	win   []byte // window of linked blocks, then the current decoded block
	out   []byte // decoded and not yet read
	hash  digest // content checksum
	n     uint64 // bytes decoded in this frame
}

// NewReader returns a reader that decompresses r.
func NewReader(r io.Reader) *Reader { return &Reader{src: r} }

// Read implements io.Reader.
func (z *Reader) Read(p []byte) (int, error) {
	for len(z.out) == 0 {
		if z.err != nil {
			return 0, z.err
		}
		if z.inFrame {
			z.err = z.readBlock()
		} else {
			z.err = z.readHeader()
		}
	}
	n := copy(p, z.out)
	z.out = z.out[n:]
	return n, nil
}

// readFull reads exactly len(b) bytes; running out of input is a format
// error (a truncated frame).
func (z *Reader) readFull(b []byte, what string) error {
	if _, err := io.ReadFull(z.src, b); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return formatErr("truncated %s", what)
		}
		return fmt.Errorf("lz4: read %s: %w", what, err)
	}
	return nil
}

// readHeader reads the next frame's header, skipping skippable frames.
// The end of input between frames is the end of the stream.
func (z *Reader) readHeader() error {
	var b [8]byte
	for {
		n, err := io.ReadFull(z.src, b[:4])
		if n == 0 && errors.Is(err, io.EOF) {
			return io.EOF
		}
		if err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return formatErr("truncated magic number")
			}
			return fmt.Errorf("lz4: read magic number: %w", err)
		}
		magic := binary.LittleEndian.Uint32(b[:4])
		switch {
		case magic == frameMagic:
			return z.readDescriptor()
		case magic&0xFFFFFFF0 == skippableMagic:
			if err := z.readFull(b[:4], "skippable frame size"); err != nil {
				return err
			}
			size := int64(binary.LittleEndian.Uint32(b[:4]))
			if n, err := io.CopyN(io.Discard, z.src, size); err != nil {
				if n < size && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
					return formatErr("truncated skippable frame")
				}
				return fmt.Errorf("lz4: skip frame: %w", err)
			}
		case magic == legacyMagic:
			return formatErr("legacy frame format not supported")
		default:
			return formatErr("not an LZ4 frame (magic number %#08x)", magic)
		}
	}
}

func (z *Reader) readDescriptor() error {
	var d [15]byte // FLG, BD, content size (8), dict ID (4), HC
	if err := z.readFull(d[:2], "frame descriptor"); err != nil {
		return err
	}
	flg, bd := d[0], d[1]
	if v := flg >> 6; v != 1 {
		return formatErr("unsupported frame version %d", v)
	}
	if flg&0x02 != 0 || bd&0x8F != 0 {
		return formatErr("reserved bits set in the frame descriptor")
	}
	code := bd >> 4 & 7
	if code < 4 {
		return formatErr("invalid block maximum size code %d", code)
	}
	z.indep, z.blockSum, z.hasSize, z.contentSum = flg&0x20 != 0, flg&0x10 != 0, flg&0x08 != 0, flg&0x04 != 0
	z.blockMax = 1 << (8 + 2*int(code)) // 4: 64 KB, 5: 256 KB, 6: 1 MB, 7: 4 MB
	n := 2
	if z.hasSize {
		if err := z.readFull(d[n:n+8], "content size"); err != nil {
			return err
		}
		z.size = binary.LittleEndian.Uint64(d[n:])
		n += 8
	}
	if flg&0x01 != 0 {
		return formatErr("dictionaries not supported")
	}
	if err := z.readFull(d[n:n+1], "header checksum"); err != nil {
		return err
	}
	// HC is the second byte of the descriptor's hash (spec 1.6.5).
	if want := byte(xxh32(d[:n]) >> 8 & 0xFF); d[n] != want {
		return formatErr("header checksum mismatch")
	}
	z.inFrame, z.n = true, 0
	z.hash.reset()
	if cap(z.win) < window+z.blockMax {
		z.win = make([]byte, 0, window+z.blockMax)
	}
	z.win = z.win[:0]
	return nil
}

// readBlock reads and decodes one block, or the end mark of the frame.
func (z *Reader) readBlock() error {
	var b [4]byte
	if err := z.readFull(b[:], "block size"); err != nil {
		return err
	}
	word := binary.LittleEndian.Uint32(b[:])
	if word == 0 {
		return z.endFrame()
	}
	stored, size := word&0x80000000 != 0, int(word&0x7FFFFFFF)
	if size > z.blockMax {
		return formatErr("block of %d bytes exceeds the frame's maximum of %d", size, z.blockMax)
	}
	if cap(z.block) < size {
		z.block = make([]byte, size, z.blockMax)
	}
	z.block = z.block[:size]
	if err := z.readFull(z.block, "block"); err != nil {
		return err
	}
	if z.blockSum {
		if err := z.readFull(b[:], "block checksum"); err != nil {
			return err
		}
		if binary.LittleEndian.Uint32(b[:]) != xxh32(z.block) {
			return formatErr("block checksum mismatch")
		}
	}
	// Keep the window linked blocks may refer to, nothing else.
	switch {
	case z.indep:
		z.win = z.win[:0]
	case len(z.win) > window:
		copy(z.win, z.win[len(z.win)-window:])
		z.win = z.win[:window]
	}
	start := len(z.win)
	if stored {
		z.win = append(z.win, z.block...)
	} else {
		var err error
		if z.win, err = decodeBlock(z.win, z.block, z.blockMax); err != nil {
			return err
		}
	}
	z.out = z.win[start:]
	z.hash.write(z.out)
	z.n += uint64(len(z.out))
	if z.hasSize && z.n > z.size {
		return formatErr("more data than the frame's content size %d", z.size)
	}
	return nil
}

func (z *Reader) endFrame() error {
	if z.contentSum {
		var b [4]byte
		if err := z.readFull(b[:], "content checksum"); err != nil {
			return err
		}
		if binary.LittleEndian.Uint32(b[:]) != z.hash.sum32() {
			return formatErr("content checksum mismatch")
		}
	}
	if z.hasSize && z.n != z.size {
		return formatErr("%d bytes decoded, the frame's content size says %d", z.n, z.size)
	}
	z.inFrame = false
	return nil
}

// decodeBlock appends the decoded block src to dst, whose contents are the
// window matches may refer to, and fails if it would decode more than maxSize
// bytes. A block ends after the literals of a sequence; one that ends after
// a match is accepted (the format lets decoders choose).
func decodeBlock(dst, src []byte, maxSize int) ([]byte, error) {
	limit := len(dst) + maxSize
	si := 0
	length := func(n int) (int, error) {
		for {
			if si >= len(src) {
				return 0, formatErr("truncated block (length)")
			}
			c := src[si]
			si++
			n += int(c)
			if n > maxSize {
				return 0, formatErr("decoded block larger than %d bytes", maxSize)
			}
			if c != 255 {
				return n, nil
			}
		}
	}
	for si < len(src) {
		token := src[si]
		si++
		lit := int(token >> 4)
		if lit == 15 {
			var err error
			if lit, err = length(lit); err != nil {
				return nil, err
			}
		}
		if lit > len(src)-si {
			return nil, formatErr("truncated block (literals)")
		}
		if lit > limit-len(dst) {
			return nil, formatErr("decoded block larger than %d bytes", maxSize)
		}
		dst = append(dst, src[si:si+lit]...)
		si += lit
		if si == len(src) {
			break // the last sequence: literals only
		}
		if len(src)-si < 2 {
			return nil, formatErr("truncated block (offset)")
		}
		off := int(src[si]) | int(src[si+1])<<8
		si += 2
		if off == 0 {
			return nil, formatErr("match offset 0")
		}
		if off > len(dst) {
			return nil, formatErr("match offset %d before the start of the data", off)
		}
		ml := int(token & 15)
		if ml == 15 {
			var err error
			if ml, err = length(ml); err != nil {
				return nil, err
			}
		}
		ml += 4
		if ml > limit-len(dst) {
			return nil, formatErr("decoded block larger than %d bytes", maxSize)
		}
		from := len(dst) - off
		if off >= ml {
			dst = append(dst, dst[from:from+ml]...)
		} else { // overlapping: byte by byte, in order
			for i := range ml {
				dst = append(dst, dst[from+i])
			}
		}
	}
	return dst, nil
}
