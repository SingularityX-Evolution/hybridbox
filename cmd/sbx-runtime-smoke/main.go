// sbx-runtime-smoke performs a real one-VM VZ lifecycle test. It is never a unit
// test substitute. Its default is strict host-enforced offline networking.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/macvz"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type event struct {
	Step  string                 `json:"step"`
	State *protocol.RuntimeState `json:"state,omitempty"`
	Note  string                 `json:"note,omitempty"`
	At    time.Time              `json:"at"`
}

func main() {
	state := flag.String("state", "/private/tmp/hybridbox-smoke/vz", "dedicated short runtime state")
	image := flag.String("image", "", "pinned local Debian Slim ARM64 image")
	helper := flag.String("helper", "", "native Linux helper binary")
	sha := flag.String("sha256", "", "pinned image digest")
	evidence := flag.String("evidence", "artifacts/implementation/mac-runtime-smoke.json", "evidence file")
	trusted := flag.Bool("trusted-lab", false, "explicit unrestricted laboratory comparison, not isolation acceptance")
	keep := flag.Bool("keep-compute", true, "retain stopped compute for follow-up guest tests")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Minute)
	defer cancel()
	a := macvz.New(macvz.Config{StateDir: *state, MaxVMs: 1})
	s := protocol.Sandbox{ID: "sb-smoke-mac", Name: "smoke-mac", NodeID: "node-smoke-mac", Project: "smoke", Owner: "smoke", Runtime: "mac-vz", Environment: protocol.Environment{ID: "debian-slim-arm64", Arch: "arm64", Image: *image, ImageSHA256: *sha, HelperPath: *helper}, Resources: protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 1}, WorkDiskID: "disk-smoke-mac", TrustedLab: *trusted}
	var events []event
	var evidenceErr error
	result := map[string]any{"status": "running", "layer": "real-mac-vz", "sandbox_id": s.ID, "state_dir": *state, "trusted_lab": *trusted}
	save := func() {
		result["events"] = events
		result["m2_timing_summary"] = summarizeEventTimings(s.Runtime, s.Environment.Arch, events)
		if err := runtimeutil.AtomicJSON(*evidence, result); err != nil {
			evidenceErr = err
			cancel()
		}
	}
	record := func(step string, st *protocol.RuntimeState, note string) {
		if st != nil {
			copy := *st
			st = &copy
		}
		events = append(events, event{step, st, note, time.Now().UTC()})
		save()
		fmt.Println(step, note)
	}
	attempted := false
	run := func() error {
		cap := a.Probe(ctx)
		if !cap.Available || (!*trusted && !cap.NetworkIsolation) {
			return fmt.Errorf("runtime unavailable: %s", cap.Reason)
		}
		record("probe", nil, cap.Reason)
		attempted = true
		st, e := a.Create(ctx, s)
		record("create", &st, "")
		if e != nil {
			return e
		}
		if !st.Ready {
			return errors.New("VM is not ready")
		}
		firstBoot := st.BootID
		ep, e := a.Endpoint(ctx, s.ID)
		if e != nil {
			return e
		}
		ssh := func(command string) (string, error) {
			host, port, e := net.SplitHostPort(ep.Address)
			if e != nil {
				return "", e
			}
			cmd := exec.CommandContext(ctx, "ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", "-o", "UserKnownHostsFile="+ep.KnownHostsPath, "-i", ep.PrivateKeyPath, "-p", port, ep.User+"@"+host, command)
			b, e := cmd.CombinedOutput()
			return strings.TrimSpace(string(b)), e
		}
		out, e := ssh("set -e; uname -m; printf '%s\\n' retained-runtime-smoke > /workspace/runtime-smoke-marker; test -c /dev/fuse")
		if e != nil {
			return fmt.Errorf("guest exec/FUSE device: %s: %w", out, e)
		}
		record("guest-exec-fuse-device", nil, out)
		if !*trusted {
			ln, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				return e
			}
			defer ln.Close()
			port := ln.Addr().(*net.TCPAddr).Port
			baseline, e := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
			if e != nil {
				return fmt.Errorf("host fixture baseline: %w", e)
			}
			accepted, e := ln.Accept()
			baseline.Close()
			if e != nil {
				return e
			}
			accepted.Close()
			record("host-fixture-baseline", nil, "host TCP listener accepted a baseline connection")
			accepts := make(chan bool, 1)
			go func() {
				conn, e := ln.Accept()
				if e == nil {
					conn.Close()
					accepts <- true
				}
			}()
			out, e = ssh(fmt.Sprintf("if timeout 3 bash -c 'echo forbidden >/dev/tcp/192.168.5.2/%d' 2>/dev/null; then echo HOST_ACCESS_ALLOWED; exit 9; fi; if timeout 3 bash -c 'echo forbidden >/dev/tcp/1.1.1.1/443' 2>/dev/null; then echo PUBLIC_ACCESS_ALLOWED; exit 10; fi; echo GUEST_EGRESS_DENIED", port))
			if e != nil {
				return fmt.Errorf("guest network isolation: %s: %w", out, e)
			}
			select {
			case <-accepts:
				return errors.New("guest reached host listener despite strict policy")
			default:
			}
			record("guest-network-negative", nil, out)
		}
		st, e = a.Stop(ctx, s.ID, false)
		record("stop", &st, "")
		if e != nil {
			return e
		}
		st, e = a.Start(ctx, s)
		record("restart", &st, "")
		if e != nil {
			return e
		}
		if !st.Ready || st.BootID == firstBoot {
			return errors.New("restart did not produce a fresh ready boot")
		}
		out, e = ssh("cat /workspace/runtime-smoke-marker")
		if e != nil || out != "retained-runtime-smoke" {
			return fmt.Errorf("workdisk persistence failed: %s %v", out, e)
		}
		record("workspace-persistence", nil, "marker survived normal stop/start")
		fresh := macvz.New(macvz.Config{StateDir: *state, MaxVMs: 1})
		restartBoot := st.BootID
		st, e = fresh.Create(ctx, s)
		if e != nil || !st.Ready || st.BootID != restartBoot {
			return errors.New("fresh runtime adapter did not reconcile an idempotent create with the live VM")
		}
		record("agent-restart-reconcile", &st, "")
		st, e = a.Stop(ctx, s.ID, false)
		record("final-stop", &st, "")
		if e != nil {
			return e
		}
		if !*keep {
			if e = a.DeleteCompute(ctx, s.ID); e != nil {
				return e
			}
			work := filepath.Join(*state, "lima", "_disks", runtimeutil.ShortID("w", s.WorkDiskID), "datadisk")
			info, statErr := os.Stat(work)
			if statErr != nil || !info.Mode().IsRegular() || info.Size() != 1<<30 {
				return fmt.Errorf("retained workspace disk validation failed: %v", statErr)
			}
			result["retained_workdisk_path"] = work
			result["retained_workdisk_bytes"] = info.Size()
			record("delete-compute", nil, "workspace retained")
		}
		return nil
	}
	e := run()
	if e != nil {
		result["status"] = "failed"
		result["error"] = e.Error()
		fmt.Fprintln(os.Stderr, e)
	} else {
		result["status"] = "passed"
	}
	if attempted {
		cleanup, c := context.WithTimeout(context.Background(), time.Minute)
		st, inspectErr := a.Inspect(cleanup, s.ID)
		if inspectErr == nil && st.State == "running" {
			st, inspectErr = a.Stop(cleanup, s.ID, false)
			if inspectErr != nil {
				st, inspectErr = a.Stop(cleanup, s.ID, true)
			}
		}
		c()
		result["cleanup_state"] = st
		if inspectErr == nil {
			inspectErr = confirmedCleanup(st)
		}
		if inspectErr != nil {
			result["cleanup_error"] = inspectErr.Error()
			result["status"] = "failed"
			if e == nil {
				e = inspectErr
			}
		}
	}
	save()
	if evidenceErr != nil {
		fmt.Fprintln(os.Stderr, "cannot persist runtime evidence:", evidenceErr)
		os.Exit(1)
	}
	if e != nil {
		os.Exit(1)
	}
}

func confirmedCleanup(st protocol.RuntimeState) error {
	if st.State != "stopped" && st.State != "deleted" && st.State != "absent" {
		return fmt.Errorf("cleanup did not confirm compute stopped: %q", st.State)
	}
	return nil
}
