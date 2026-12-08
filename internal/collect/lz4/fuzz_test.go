package lz4

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	// Only in tests, as the reference this decoder is compared with: it
	// never reaches the provenum-collect binary (cmd/provenum-collect
	// deps_test.go checks the binary's dependencies).
	ref "github.com/pierrec/lz4/v4"
)

// fuzzLimit bounds what one fuzz input may decode to, in both decoders.
const fuzzLimit = 8 << 20

func readLimited(r io.Reader) ([]byte, bool, error) {
	b, err := io.ReadAll(io.LimitReader(r, fuzzLimit+1))
	return b, len(b) > fuzzLimit, err
}

// FuzzRoundTrip compresses arbitrary data with the reference encoder, with
// options from the fuzzer (block size, block and content checksums, content
// size, compression level), and decodes it with this decoder.
func FuzzRoundTrip(f *testing.F) {
	f.Add([]byte("Package: openssl\nVersion: 3.0.23-1~deb12u1\n\n"), uint8(0))
	f.Add(bytes.Repeat([]byte("Package: libssl3\n"), 9000), uint8(0x1F))
	f.Add(fixture(f, "linked-64k-hc.lz4"), uint8(0x0A)) // incompressible
	f.Add([]byte{}, uint8(0x04))
	sizes := []ref.BlockSize{ref.Block64Kb, ref.Block256Kb, ref.Block1Mb, ref.Block4Mb}
	levels := []ref.CompressionLevel{ref.Fast, ref.Level1, ref.Level5, ref.Level9}
	f.Fuzz(func(t *testing.T, data []byte, opts uint8) {
		var buf bytes.Buffer
		zw := ref.NewWriter(&buf)
		o := []ref.Option{ref.BlockSizeOption(sizes[opts&3]), ref.CompressionLevelOption(levels[opts>>2&3]),
			ref.BlockChecksumOption(opts&0x10 != 0), ref.ChecksumOption(opts&0x20 == 0), ref.ConcurrencyOption(1)}
		if opts&0x40 != 0 {
			o = append(o, ref.SizeOption(uint64(len(data))))
		}
		if err := zw.Apply(o...); err != nil {
			t.Fatal(err)
		}
		if _, err := zw.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		got, err := decode(buf.Bytes())
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("decoded %d bytes, want %d", len(got), len(data))
		}
	})
}

// FuzzDecodeMatchesReference feeds arbitrary input to this decoder and to
// the reference. Whatever the reference decodes, this decoder decodes to
// the same bytes; what it decodes, the reference decodes too. Exceptions,
// both features apt never writes: dictionaries and the legacy format, which
// this decoder refuses with an error naming them.
func FuzzDecodeMatchesReference(f *testing.F) {
	for _, n := range []string{"apt-bookworm-updates-Packages.lz4", "linked-64k-blockcrc-size.lz4", "linked-64k-hc.lz4",
		"indep-256k-nocrc.lz4", "empty.lz4"} {
		b := fixture(f, n)
		f.Add(b)
		f.Add(b[:len(b)/2])
	}
	f.Add(frame(0x40, 0x40, le32(0x80000004), []byte("abcd"), le32(4), []byte{0x03, 0x04, 0x00, 0x00}, le32(0)))
	f.Add([]byte{0x5A, 0x2A, 0x4D, 0x18, 1, 0, 0, 0, 'x'})
	f.Fuzz(func(t *testing.T, in []byte) {
		got, gotBig, err := readLimited(NewReader(bytes.NewReader(in)))
		want, wantBig, refErr := readLimited(ref.NewReader(bytes.NewReader(in)))
		if gotBig || wantBig {
			return // beyond what one input may decode to: not compared
		}
		if err != nil && !errors.Is(err, ErrFormat) {
			t.Fatalf("error without ErrFormat: %v", err)
		}
		unsupported := err != nil && (strings.Contains(err.Error(), "dictionaries not supported") ||
			strings.Contains(err.Error(), "legacy frame format not supported"))
		switch {
		case err == nil && refErr == nil:
			if !bytes.Equal(got, want) {
				t.Fatalf("decoded %d bytes, the reference %d", len(got), len(want))
			}
		case err != nil && refErr == nil && !unsupported:
			t.Fatalf("the reference decodes it (%d bytes), this decoder fails: %v", len(want), err)
		case err == nil && refErr != nil:
			t.Fatalf("this decoder decodes it (%d bytes), the reference fails: %v", len(got), refErr)
		}
	})
}
