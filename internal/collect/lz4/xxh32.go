package lz4

import (
	"encoding/binary"
	"math/bits"
)

// xxHash32 with seed 0, as the LZ4 frame format uses it for its header,
// block and content checksums. Reference: xxHash specification,
// github.com/Cyan4973/xxHash/blob/release/doc/xxhash_spec.md (XXH32).
const (
	prime1 uint32 = 2654435761
	prime2 uint32 = 2246822519
	prime3 uint32 = 3266489917
	prime4 uint32 = 668265263
	prime5 uint32 = 374761393
)

// digest is a streaming XXH32 with seed 0.
type digest struct {
	v1, v2, v3, v4 uint32
	total          uint64
	mem            [16]byte
	n              int // bytes in mem
}

func (d *digest) reset() {
	p1, p2 := prime1, prime2 // variables: the sums wrap around, as in the reference
	*d = digest{v1: p1 + p2, v2: p2, v3: 0, v4: 0 - p1}
}

func round(acc, in uint32) uint32 {
	return bits.RotateLeft32(acc+in*prime2, 13) * prime1
}

func (d *digest) stripe(b []byte) {
	d.v1 = round(d.v1, binary.LittleEndian.Uint32(b[0:]))
	d.v2 = round(d.v2, binary.LittleEndian.Uint32(b[4:]))
	d.v3 = round(d.v3, binary.LittleEndian.Uint32(b[8:]))
	d.v4 = round(d.v4, binary.LittleEndian.Uint32(b[12:]))
}

func (d *digest) write(b []byte) {
	d.total += uint64(len(b))
	if d.n > 0 {
		k := copy(d.mem[d.n:], b)
		d.n += k
		b = b[k:]
		if d.n < 16 {
			return
		}
		d.stripe(d.mem[:])
		d.n = 0
	}
	for len(b) >= 16 {
		d.stripe(b[:16])
		b = b[16:]
	}
	d.n = copy(d.mem[:], b)
}

func (d *digest) sum32() uint32 {
	var h uint32
	if d.total >= 16 {
		h = bits.RotateLeft32(d.v1, 1) + bits.RotateLeft32(d.v2, 7) + bits.RotateLeft32(d.v3, 12) + bits.RotateLeft32(d.v4, 18)
	} else {
		h = prime5 // seed 0
	}
	h += uint32(d.total & 0xFFFFFFFF) // the length modulo 2^32, as the spec says
	b := d.mem[:d.n]
	for len(b) >= 4 {
		h += binary.LittleEndian.Uint32(b) * prime3
		h = bits.RotateLeft32(h, 17) * prime4
		b = b[4:]
	}
	for _, c := range b {
		h += uint32(c) * prime5
		h = bits.RotateLeft32(h, 11) * prime1
	}
	h ^= h >> 15
	h *= prime2
	h ^= h >> 13
	h *= prime3
	h ^= h >> 16
	return h
}

// xxh32 hashes b with seed 0.
func xxh32(b []byte) uint32 {
	var d digest
	d.reset()
	d.write(b)
	return d.sum32()
}
