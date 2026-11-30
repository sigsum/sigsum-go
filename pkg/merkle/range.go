package merkle

import (
	"slices"

	"sigsum.org/sigsum-go/v2/pkg/crypto"
)

// Represents a compact range starting at index zero. Consists of a
// hash of one power-of-two subtree per one-bit in current size. See
// https://github.com/transparency-dev/merkle/blob/main/docs/compact_ranges.md
// for the general definition.
type CompactRange []crypto.Hash

// Compute compact range, i.e., one hash for each one-bit in the size,
// each hash representing a complete tree of size corresponding to the
// bit weight.
func CompactRangeOf(leaves []crypto.Hash) CompactRange {
	return CompactRange{}.appendDestructively(0, leaves)
}

// Constructs a new CompactRange, leaving input unmodified.
func (cr CompactRange) Append(size uint64, leaves []crypto.Hash) CompactRange {
	return slices.Clone(cr).appendDestructively(size, leaves)
}

func (cr CompactRange) Root() crypto.Hash {
	if len(cr) == 0 {
		return HashEmptyTree()
	}
	h := cr[len(cr)-1]
	for i := len(cr) - 1; i > 0; i-- {
		h = HashInteriorNode(&cr[i-1], &h)
	}
	return h
}

// Like append, returns the new range, but also mutates the input.
func (cr CompactRange) appendDestructively(size uint64, leaves []crypto.Hash) CompactRange {
	for i, h := range leaves {
		for s := size + uint64(i) + 1; (s & 1) == 0; s >>= 1 {
			h = HashInteriorNode(&cr[len(cr)-1], &h)
			cr = cr[:len(cr)-1]
		}
		cr = append(cr, h)
	}
	return cr
}
