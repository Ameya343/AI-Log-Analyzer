//go:build !windows

package main

import (
	"fmt"
	"os"
	"syscall"
)

func openShared(path string) (*os.File, error) { return os.Open(path) }

// fileID identifies a file independently of its name (device + inode), so rotation is noticed.
func fileID(f *os.File) (string, error) {
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	return statID(fi)
}

func pathID(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	return statID(fi)
}

func statID(fi os.FileInfo) (string, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", fmt.Errorf("no inode information for %s", fi.Name())
	}
	return fmt.Sprintf("%x-%x", uint64(st.Dev), uint64(st.Ino)), nil //nolint:unconvert // Dev is int32 on some OSes
}
