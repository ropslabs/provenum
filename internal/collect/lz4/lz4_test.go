package lz4

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "lz4", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decode(b []byte) ([]byte, error) {
	return io.ReadAll(NewReader(bytes.NewReader(b)))
}

// Real files: one apt wrote, three from the reference encoder (lz4 1.9.4);
// see testdata/lz4/README.md.
func TestFixtures(t *testing.T) {
	const apt = "80a1f6ee524222c49f230fc5700d00f946d0a47eb5258180106dd03df126e16a"
	const excerpt = "d0233e0afdebc97908881ac1e46b394cc55ccbdb5d8ede1d22f8e300bafce83c"
	for _, c := range []struct {
		name, sha string
		size      int
	}{
		{"apt-bookworm-updates-Packages.lz4", apt, 32757},
		{"linked-64k-blockcrc-size.lz4", excerpt, 150000},
		{"linked-64k-hc.lz4", excerpt, 150000},
		{"indep-256k-nocrc.lz4", excerpt, 150000},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, err := decode(fixture(t, c.name))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(out)
			if len(out) != c.size || hex.EncodeToString(sum[:]) != c.sha {
				t.Errorf("%d bytes, sha256 %x", len(out), sum)
			}
			if !bytes.HasPrefix(out, []byte("Package: ")) {
				t.Errorf("starts with %q", out[:20])
			}
		})
	}
	// Concatenated frames, with a skippable frame between them.
	skip := []byte{0x5A, 0x2A, 0x4D, 0x18, 3, 0, 0, 0, 'x', 'y', 'z'}
	in := append(append(append(fixture(t, "linked-64k-hc.lz4"), skip...), fixture(t, "empty.lz4")...), fixture(t, "indep-256k-nocrc.lz4")...)
	out, err := decode(in)
	if err != nil || len(out) != 300000 || !bytes.Equal(out[:150000], out[150000:]) {
		t.Errorf("concatenated: %d bytes, %v", len(out), err)
	}
	if out, err := decode(fixture(t, "empty.lz4")); err != nil || len(out) != 0 {
		t.Errorf("empty frame: %q %v", out, err)
	}
	if out, err := decode(nil); err != nil || len(out) != 0 {
		t.Errorf("no input: %q %v", out, err)
	}
}

func TestXXH32(t *testing.T) {
	// Test vectors of the reference implementation (seed 0).
	for in, want := range map[string]uint32{
		"":    0x02CC5D05,
		"a":   0x550D7456,
		"abc": 0x32D153FF,
		"Nobody inspects the spammish repetition": 0xE2293B2F,
	} {
		if got := xxh32([]byte(in)); got != want {
			t.Errorf("xxh32(%q) = %#08x, want %#08x", in, got, want)
		}
	}
	// Streaming in odd pieces gives the same sum.
	data := bytes.Repeat([]byte("0123456789abcdefghij"), 50)
	var d digest
	d.reset()
	for i := 0; i < len(data); i += 7 {
		d.write(data[i:min(i+7, len(data))])
	}
	if d.sum32() != xxh32(data) {
		t.Error("streaming differs")
	}
}

// frame builds a frame: FLG, BD, blocks as given (raw size words and data).
func frame(flg, bd byte, body ...[]byte) []byte {
	b := []byte{0x04, 0x22, 0x4D, 0x18, flg, bd}
	b = append(b, byte(xxh32(b[4:6])>>8))
	for _, p := range body {
		b = append(b, p...)
	}
	return b
}

func le32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

func TestMalformed(t *testing.T) {
	good := fixture(t, "linked-64k-blockcrc-size.lz4")
	flip := func(i int) []byte {
		b := bytes.Clone(good)
		b[i] ^= 0x01
		return b
	}
	stored := func(s string) []byte { return append(le32(0x80000000|uint32(len(s))), s...) }
	end := le32(0)
	for name, c := range map[string]struct {
		in   []byte
		want string
	}{
		"bad magic":             {[]byte("PK\x03\x04rest"), "not an LZ4 frame"},
		"legacy":                {[]byte{0x02, 0x21, 0x4C, 0x18, 0, 0, 0, 0}, "legacy frame format not supported"},
		"truncated magic":       {[]byte{0x04, 0x22}, "truncated magic number"},
		"version 0":             {frame(0x00, 0x40, end), "unsupported frame version 0"},
		"reserved FLG bit":      {frame(0x42, 0x40, end), "reserved bits"},
		"reserved BD bit":       {frame(0x40, 0x41, end), "reserved bits"},
		"block size code 3":     {frame(0x40, 0x30, end), "invalid block maximum size code 3"},
		"dictionary":            {frame(0x41, 0x40, le32(7), end), "dictionaries not supported"},
		"header checksum":       {flip(6), "header checksum mismatch"},
		"block checksum":        {flip(20), "block checksum mismatch"},
		"truncated block":       {good[:100], "truncated block"},
		"no end mark":           {frame(0x60, 0x40, stored("abc")), "truncated block size"},
		"block over maximum":    {frame(0x60, 0x40, le32(0x80000000|70000)), "exceeds the frame's maximum"},
		"offset 0":              {frame(0x60, 0x40, le32(8), []byte{0x10, 'a', 0x00, 0x00, 0x10, 'b', 0, 0}, end), "match offset 0"},
		"offset before start":   {frame(0x60, 0x40, le32(4), []byte{0x10, 'a', 0x02, 0x00}, end), "before the start"},
		"literals past the end": {frame(0x60, 0x40, le32(2), []byte{0x50, 'a'}, end), "truncated block (literals)"},
		"truncated offset":      {frame(0x60, 0x40, le32(3), []byte{0x10, 'a', 0x01}, end), "truncated block (offset)"},
		"truncated length": {frame(0x60, 0x40, le32(8), []byte{0x1F, 'a', 0x01, 0x00, 0xFF, 0xFF, 0xFF, 0xFF}, end),
			"truncated block (length)"},
		"match longer than the block maximum": {frame(0x60, 0x40, le32(0x108), append([]byte{0x1F, 'a', 0x01, 0x00},
			append(bytes.Repeat([]byte{0xFF}, 0x104), 0x00)...), end), "decoded block larger than 65536 bytes"},
		"content checksum": {frame(0x64, 0x40, stored("abc"), end, le32(1)), "content checksum mismatch"},
		"content size": {func() []byte {
			b := []byte{0x04, 0x22, 0x4D, 0x18, 0x68, 0x40}
			b = binary.LittleEndian.AppendUint64(b, 5)
			b = append(b, byte(xxh32(b[4:])>>8))
			return append(append(b, stored("abc")...), end...)
		}(), "3 bytes decoded, the frame's content size says 5"},
		"independent block refers to the previous": {frame(0x60, 0x40, stored("abcd"), le32(4), []byte{0x00, 0x04, 0x00, 0x00}, end),
			"before the start"},
		"trailing garbage": {append(fixture(t, "empty.lz4"), 'x', 'y', 'z', 'w'), "not an LZ4 frame"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := decode(c.in)
			if err == nil || !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want %q", err, c.want)
			}
		})
	}
	// Linked blocks may refer to the previous block, and overlap.
	out, err := decode(frame(0x40, 0x40, stored("abcd"), le32(4), []byte{0x03, 0x04, 0x00, 0x00}, end))
	if err != nil || string(out) != "abcdabcdabc" {
		t.Errorf("linked: %q %v", out, err)
	}
}

// The decoder holds at most one block and the window, whatever the input.
func TestMemoryBound(t *testing.T) {
	r := NewReader(bytes.NewReader(fixture(t, "linked-64k-hc.lz4")))
	if _, err := io.Copy(io.Discard, r); err != nil {
		t.Fatal(err)
	}
	if cap(r.win) > window+64<<10 || cap(r.block) > 64<<10 {
		t.Errorf("window %d, block %d", cap(r.win), cap(r.block))
	}
}
