// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package permission

import (
	"os"
	"unicode/utf16"
)

func getenv(k string) string { return os.Getenv(k) }

func readFile(p string) ([]byte, error) { return os.ReadFile(p) }

func utf16Units(s string) []uint16 { return utf16.Encode([]rune(s)) }
