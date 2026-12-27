//go:build !linux

package main

import (
	"context"
	"os"
)

// The protected store and installed service managers are Linux-only.
func readLogKeys(context.Context, *os.File, chan<- byte) {}
