// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package actionrecord

import (
	_ "embed"
	"strings"
)

// The vocabulary of the action record. ACTION_CHANNELS.tsv is the one list: a new channel kind or value is a row there.
//
//go:embed ACTION_CHANNELS.tsv
var channelsTSV string

type wordKey struct{ set, of string }

var vocabulary = loadVocabulary()

// loadVocabulary: (set, of) -> name -> shape.
func loadVocabulary() map[wordKey]map[string]string {
	v := map[wordKey]map[string]string{}
	for _, l := range strings.Split(channelsTSV, "\n")[3:] { // two comment lines and the header
		c := strings.Split(l, "\t")
		if len(c) != 6 {
			continue
		}
		k := wordKey{c[0], c[1]}
		if v[k] == nil {
			v[k] = map[string]string{}
		}
		name := c[2]
		if c[0] == "type" {
			name += "\t" + c[3] // a message type and the reader it needs
		}
		v[k][name] = c[3]
	}
	return v
}

// Words are the names of one set of the vocabulary (entry, basis, reason, ...).
func Words(set string) map[string]string { return vocabulary[wordKey{set, ""}] }

func valuesOf(kind string) map[string]string { return vocabulary[wordKey{"value", kind}] }

func isWord(set, w string) bool { _, ok := Words(set)[w]; return ok }
