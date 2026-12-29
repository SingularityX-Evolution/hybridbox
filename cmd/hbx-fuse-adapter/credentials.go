//go:build linux || darwin

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

const maxSecret = 64 << 10

var safeDirectory = regexp.MustCompile("^[a-zA-Z0-9/_.-]+$")
var unsafeFile = errors.New("unsafe credential")

func owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func privateDir(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	info, statErr := os.Lstat(path)
	return err == nil && resolved == path && statErr == nil && info.Mode() == os.ModeDir|0700 && owned(info)
}

// Protocol files contain raw VALUE bytes, including any trailing newline.
func readSecret(name string) ([]byte, error) {
	before, err := os.Lstat(name)
	if err != nil || before.Mode() != 0600 || !owned(before) || before.Size() < 1 || before.Size() > maxSecret {
		return nil, unsafeFile
	}
	file, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, unsafeFile
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !os.SameFile(before, info) || info.Mode() != 0600 || !owned(info) || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, unsafeFile
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSecret+1))
	if err != nil || len(data) > maxSecret || int64(len(data)) != before.Size() || bytes.IndexByte(data, 0) >= 0 {
		clear(data)
		return nil, unsafeFile
	}
	return data, nil
}

type stage struct {
	dir   string
	files []*os.File
}

func (s *stage) write(name string, data []byte) (string, error) {
	path := filepath.Join(s.dir, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	s.files = append(s.files, f)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	return path, err
}

// Wipe through the original descriptors even if a pathname changes.
func (s *stage) close() bool {
	ok := true
	for _, f := range s.files {
		st, err := f.Stat()
		if err == nil && st.Size() <= 3*maxSecret {
			_, err = f.WriteAt(make([]byte, st.Size()), 0)
		}
		if err != nil {
			ok = false
		}
		if f.Truncate(0) != nil {
			ok = false
		}
		if f.Close() != nil {
			ok = false
		}
	}
	if s.dir != "" && os.RemoveAll(s.dir) != nil {
		ok = false
	}
	s.dir = ""
	s.files = nil
	return ok
}

func (s *stage) load(r request) (map[string][]byte, error) {
	values := map[string][]byte{}
	seen := map[string]bool{}
	parent := ""
	for key, path := range r.flags {
		if !strings.HasSuffix(key, "-file") {
			continue
		}
		if parent == "" {
			parent = filepath.Dir(path)
		}
		if parent != filepath.Dir(path) || seen[path] || !privateDir(parent) {
			return values, unsafeFile
		}
		seen[path] = true
		value, err := readSecret(path)
		if err != nil {
			return values, err
		}
		values[key] = value
	}
	// The helper owns this directory and removes it even after launcher failure.
	if !safeDirectory.MatchString(parent) {
		return values, unsafeFile
	}
	var err error
	s.dir, err = os.MkdirTemp(parent, "adapter-")
	if err != nil || !privateDir(s.dir) {
		return values, unsafeFile
	}
	return values, nil
}
