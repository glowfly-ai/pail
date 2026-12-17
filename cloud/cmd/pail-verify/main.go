// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// Usage: pail-verify (export ZIP | seal CHAIN.json) --service-keys KEYS.json
package main

import (
	"fmt"
	"github.com/glowfly/pail/services/pkg/anchorverify"
	"io"
	"os"
)

func read(name string, max int64) []byte {
	f, e := os.Open(name)
	if e != nil {
		return nil
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil
	}
	return b
}
func run(a []string) int {
	v := "CANNOT_VERIFY"
	if len(a) == 4 && a[2] == "--service-keys" {
		if b := read(a[1], 64<<20); b != nil {
			v = anchorverify.Verify(a[0], b, read(a[3], 1<<20))
		}
	}
	fmt.Println(v)
	switch v {
	case "VERIFIED_TSA_PENDING":
		return 0
	case "FINDING":
		return 1
	}
	return 2
}
func main() { os.Exit(run(os.Args[1:])) }
