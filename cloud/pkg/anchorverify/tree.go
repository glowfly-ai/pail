// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package anchorverify

import (
	"bytes"
	"crypto/sha256"
)

func node(l, r []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}

// RFC 6962: collapse unpaired right-edge nodes without consuming siblings.
func included(leaf []byte, index, size uint64, path [][]byte, root []byte) bool {
	if index >= size {
		return false
	}
	h := sha256.Sum256(append([]byte{0}, leaf...))
	cur := h[:]
	end := size - 1
	for _, sib := range path {
		if len(sib) != 32 || end == 0 {
			return false
		}
		if index&1 == 1 || index == end {
			cur = node(sib, cur)
			for index != 0 && index&1 == 0 {
				index >>= 1
				end >>= 1
			}
		} else {
			cur = node(cur, sib)
		}
		index >>= 1
		end >>= 1
	}
	return end == 0 && bytes.Equal(root, cur)
}
func consistent(a, b seal) bool {
	p := b.Consistency
	if a.Size == 0 {
		empty := sha256.Sum256(nil)
		return len(p) == 0 && (b.Size != 0 || bytes.Equal(empty[:], b.Root))
	}
	if a.Size > b.Size {
		return false
	}
	if a.Size == b.Size {
		return len(p) == 0 && bytes.Equal(a.Root, b.Root)
	}
	x, y := a.Size-1, b.Size-1
	for x&1 == 1 {
		x >>= 1
		y >>= 1
	}
	old := a.Root
	if x != 0 {
		if len(p) == 0 || len(p[0]) != 32 {
			return false
		}
		old, p = p[0], p[1:]
	}
	cur := old
	for _, s := range p {
		if len(s) != 32 || y == 0 {
			return false
		}
		if x&1 == 1 || x == y {
			old = node(s, old)
			cur = node(s, cur)
			for x != 0 && x&1 == 0 {
				x >>= 1
				y >>= 1
			}
		} else {
			cur = node(cur, s)
		}
		x >>= 1
		y >>= 1
	}
	return y == 0 && bytes.Equal(old, a.Root) && bytes.Equal(cur, b.Root)
}
