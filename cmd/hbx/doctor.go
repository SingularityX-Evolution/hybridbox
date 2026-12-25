//go:build !windows && !hbx_client_only

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
)

func (a *app) doctor(ctx context.Context, args []string) error {
	fs := a.flags("doctor")
	if e := parse(fs, args); e != nil {
		return e
	}
	result := map[string]any{"platform": runtime.GOOS + "/" + runtime.GOARCH, "read_only": true, "vm_runtime_tested": false}
	if p, e := exec.LookPath("limactl"); e == nil {
		vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		b, err := exec.CommandContext(vctx, p, "--version").CombinedOutput()
		cancel()
		result["lima"] = map[string]any{"path": p, "version": strings.TrimSpace(string(b)), "available": err == nil}
	} else {
		result["lima"] = map[string]any{"available": false}
	}
	if runtime.GOOS == "linux" {
		f, e := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
		result["kvm_device_accessible"] = e == nil
		if e == nil {
			f.Close()
		}
	}
	var stat syscall.Statfs_t
	if e := syscall.Statfs(".", &stat); e == nil {
		result["free_bytes"] = uint64(stat.Bavail) * uint64(stat.Bsize)
		result["minimum_free_bytes"] = uint64(20 << 30)
	}
	tool := ".tools/go1.27.2/go/bin/go"
	if p, e := filepath.Abs(tool); e == nil {
		if _, e = os.Stat(p); e == nil {
			vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			cmd := exec.CommandContext(vctx, p, "version")
			cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
			b, e := cmd.Output()
			cancel()
			result["project_go"] = map[string]any{"available": e == nil, "version": strings.TrimSpace(string(b))}
		} else {
			result["project_go"] = map[string]any{"available": false}
		}
	}
	if cfg, e := client.Load(a.readConfigPath()); e == nil {
		c, e := client.New(cfg)
		if e != nil {
			result["control"] = "configuration invalid"
		} else {
			var health any
			e = c.Do(ctx, "GET", "/healthz", nil, &health, "")
			c.Close()
			result["control"] = map[string]any{"tls_verified": e == nil, "node_identity": cfg.NodeID != ""}
			if e != nil {
				result["control_error"] = fmt.Sprintf("%T", e)
			}
		}
	} else {
		result["control"] = "configuration absent or invalid"
	}
	return a.print(result)
}
