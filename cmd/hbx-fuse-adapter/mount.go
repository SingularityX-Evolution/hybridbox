//go:build linux || darwin

package main

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

var (
	toolPath   = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	mountTable = "/proc/self/mountinfo"
)

type launcher struct {
	request
	null *os.File
}

func trustedTool(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat != nil && (stat.Uid == 0 || owned(info)) &&
		info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 && info.Mode().Perm()&0022 == 0
}

// Never search the working directory, use the launcher's HOME, or pass on
// credentials, proxy settings, agent sockets or inherited standard streams.
func (r launcher) command(ctx context.Context, name string, args ...string) *exec.Cmd {
	for _, dir := range filepath.SplitList(toolPath) {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && trustedTool(info) {
			cmd := exec.CommandContext(ctx, path, args...)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = r.null, r.null, r.null
			cmd.Dir = "/"
			cmd.Env = []string{"PATH=" + toolPath, "HOME=/", "LC_ALL=C"}
			cmd.WaitDelay = time.Second
			return cmd
		}
	}
	return nil
}

func directory(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && owned(info) && info.Mode().Perm()&0022 == 0
}

// Protocol targets contain no mountinfo escapes. Reject occupied targets,
// ambiguous stacks and mounts with a different kernel access mode.
func (r request) status() (mounted, ok bool) {
	file, err := os.Open(mountTable)
	if err != nil {
		return false, false
	}
	defer file.Close()
	scan := bufio.NewScanner(file)
	scan.Buffer(make([]byte, 4096), 1<<20)
	for scan.Scan() {
		left, right, found := strings.Cut(scan.Text(), " - ")
		// The source between the filesystem and superblock options may be empty.
		a, b := strings.Fields(left), strings.Split(right, " ")
		if !found || len(a) < 6 || len(b) != 3 || b[0] == "" || b[2] == "" {
			return false, false
		}
		if a[4] != r.target {
			continue
		}
		if mounted || !strings.HasPrefix(b[0], "fuse.") || len(b[0]) <= 5 {
			return true, false
		}
		mounted = true
		options := strings.Split(a[5], ",")
		ro := r.flags["read-only"] != ""
		if slices.Contains(options, "ro") != ro || slices.Contains(options, "rw") == ro || (!ro && slices.Contains(strings.Split(b[2], ","), "ro")) {
			return true, false
		}
	}
	return mounted, scan.Err() == nil
}

func (r launcher) accessible(ctx context.Context) bool {
	for _, op := range []string{"-r", "-x", "-w"} {
		args := []string{"-u", "sbx", "--", "/usr/bin/test"}
		if op == "-w" && r.flags["read-only"] != "" {
			args = append(args, "!")
		}
		cmd := r.command(ctx, "runuser", append(args, op, r.target)...)
		if cmd == nil || cmd.Run() != nil {
			return false
		}
	}
	return true
}

func (r launcher) start(ctx context.Context, cmd *exec.Cmd, s *stage) int {
	// A foreground backend is the daemon, including in a Type=forking unit.
	// Its lifetime after readiness must not depend on the launch context.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if cmd.Start() != nil {
		return failed
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	ready := false
	defer func() {
		if !ready {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			select {
			case <-done:
			case <-time.After(time.Second):
			}
		}
	}()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return failed
		case <-done:
			return failed
		case <-tick.C:
			mounted, ok := r.status()
			if !ok {
				return failed
			}
			if !mounted {
				continue
			}
			if !r.accessible(ctx) {
				return failed
			}
			if !s.close() {
				return failed
			}
			if mounted, ok = r.status(); !mounted || !ok || ctx.Err() != nil {
				return failed
			}
			select {
			case <-done:
				return failed
			default:
				ready = true
				return 0
			}
		}
	}
}

func mount(r request) (code int) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	if !directory(dataRoot) || !directory(r.target) {
		return invalid
	}
	var s stage
	values, err := s.load(r)
	defer func() {
		for _, v := range values {
			clear(v)
		}
		if s.dir != "" && !s.close() {
			code = failed
		}
	}()
	if err != nil {
		return invalid
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return failed
	}
	defer null.Close()
	launch := launcher{request: r, null: null}
	cmd, code := launch.backend(ctx, &s, values)
	if code != 0 {
		return code
	}
	if !directory(dataRoot) || !directory(r.target) {
		return invalid
	}
	if mounted, ok := r.status(); mounted || !ok || ctx.Err() != nil {
		return failed
	}
	return launch.start(ctx, cmd, &s)
}
