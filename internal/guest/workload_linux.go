//go:build linux

package guest

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"golang.org/x/sys/unix"
)

var managedID = regexp.MustCompile(`^proc-[0-9a-f]{24}$`)

const guestUID = 1000
const guestGID = 1000

func handleWorkload(ctx context.Context, req Request) Reply {
	if os.Geteuid() != 0 {
		return Reply{Error: "guest workload management requires guest root"}
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || req.BootID == "" || strings.TrimSpace(string(boot)) != req.BootID {
		return Reply{Error: "guest boot identity changed"}
	}
	switch req.Action {
	case "install-credential":
		if req.Credential == nil || installCredential(*req.Credential) != nil {
			return Reply{Error: "credential installation failed"}
		}
		return Reply{}
	case "managed-processes":
		if len(req.Processes) == 0 || len(req.Processes) > 64 {
			return Reply{Error: "invalid managed process batch"}
		}
		var result Reply
		for _, c := range req.Processes {
			if !managedID.MatchString(c.ID) || c.BootID != req.BootID {
				return Reply{Error: "invalid managed process command"}
			}
			status, err := manageProcess(ctx, c)
			if err != nil {
				status = protocol.ProcessStatus{State: "unknown", Reason: "GuestProcessUnavailable"}
			}
			result.ProcessUpdates = append(result.ProcessUpdates, protocol.ProcessObservation{
				ID: c.ID, Revision: c.Revision, Status: status, Acknowledged: err == nil && status.State != "unknown",
			})
		}
		return result
	case "credential-status":
		if err := checkInstalledCredential(); err != nil {
			return Reply{Error: "workload credential unavailable"}
		}
		return Reply{}
	case "configure-low-port-forward":
		if req.LowPortForward == nil || configureLowPort(ctx, *req.LowPortForward) != nil {
			return Reply{Error: "guest bridge setup failed"}
		}
		return Reply{}
	}
	return Reply{Error: "unsupported workload request"}
}

func tmpfsRun() (*os.Root, error) {
	run, err := os.OpenRoot("/run")
	if err != nil {
		return nil, err
	}
	fd, err := run.Open(".")
	if err != nil {
		run.Close()
		return nil, err
	}
	defer fd.Close()
	var st unix.Statfs_t
	if err := unix.Fstatfs(int(fd.Fd()), &st); err != nil || st.Type != unix.TMPFS_MAGIC {
		run.Close()
		return nil, errors.New("/run must reside on tmpfs")
	}
	return run, nil
}

func privateDirectory(root *os.Root, name string, mode fs.FileMode) error {
	if err := root.Mkdir(name, mode); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != mode {
		return errors.New("unsafe secret directory")
	}
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	var owner unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &owner); err != nil || owner.Uid != 0 || owner.Mode&0777 != uint32(mode) {
		return errors.New("unsafe secret directory owner or mode")
	}
	var mount unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &mount); err != nil || mount.Type != unix.TMPFS_MAGIC {
		return errors.New("guest secret directories must reside on tmpfs")
	}
	return nil
}

func secretRoot(run *os.Root) (*os.Root, error) {
	if err := privateDirectory(run, "sbx-secrets", 0711); err != nil {
		return nil, err
	}
	return run.OpenRoot("sbx-secrets")
}

func writeSecret(root *os.Root, name string, data []byte) error {
	parent := filepath.Dir(name)
	if parent != "." {
		current := ""
		for component := range strings.SplitSeq(parent, "/") {
			current = filepath.Join(current, component)
			if err := privateDirectory(root, current, 0711); err != nil {
				return err
			}
		}
	}
	tmp := filepath.Join(parent, "."+protocol.NewID("secret"))
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	_, writeErr := f.Write(data)
	err = errors.Join(writeErr, f.Chown(guestUID, guestGID), f.Close())
	if err != nil {
		return err
	}
	return root.Rename(tmp, name)
}

func writeProcessSecrets(files []protocol.SecretFile) error {
	if len(files) == 0 {
		return nil
	}
	run, err := tmpfsRun()
	if err != nil {
		return err
	}
	defer run.Close()
	root, err := secretRoot(run)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, file := range files {
		raw, err := file.Decode()
		if err != nil {
			return err
		}
		if err := writeSecret(root, strings.TrimPrefix(file.TargetPath, protocol.SecretRoot+"/"), raw); err != nil {
			return err
		}
	}
	return nil
}

var credentialSerial = regexp.MustCompile(`^[0-9a-f]{1,32}$`)

func installCredential(c protocol.CredentialDelivery) error {
	if len(c.Files) != 3 || !credentialSerial.MatchString(c.Serial) || !time.Now().Before(c.ExpiresAt) {
		return errors.New("invalid credential delivery")
	}
	run, err := tmpfsRun()
	if err != nil {
		return err
	}
	defer run.Close()
	root, err := secretRoot(run)
	if err != nil {
		return err
	}
	defer root.Close()
	previous, _ := root.Readlink("mtls")
	if previous == ".mtls-"+c.Serial {
		return nil
	}
	name := ".mtls-" + c.Serial
	seen := map[string]bool{}
	for _, file := range c.Files {
		base := strings.TrimPrefix(file.TargetPath, protocol.SecretRoot+"/mtls/")
		if (base != "client.crt" && base != "client.key" && base != "ca.crt") || seen[base] {
			return errors.New("invalid credential path")
		}
		seen[base] = true
		raw, err := file.Decode()
		if err != nil {
			return err
		}
		if err := writeSecret(root, name+"/"+base, raw); err != nil {
			return err
		}
	}
	tmp := "." + protocol.NewID("mtls-link")
	if err := root.Symlink(name, tmp); err != nil {
		return err
	}
	defer root.Remove(tmp)
	if err := root.Rename(tmp, "mtls"); err != nil {
		return err
	}
	if serial, ok := strings.CutPrefix(previous, ".mtls-"); ok && credentialSerial.MatchString(serial) {
		_ = root.RemoveAll(previous)
	}
	return nil
}

func checkInstalledCredential() error {
	run, err := tmpfsRun()
	if err != nil {
		return err
	}
	defer run.Close()
	root, err := secretRoot(run)
	if err != nil {
		return err
	}
	defer root.Close()
	target, err := root.Readlink("mtls")
	if err != nil {
		return err
	}
	serial, ok := strings.CutPrefix(target, ".mtls-")
	if !ok || !credentialSerial.MatchString(serial) {
		return errors.New("invalid credential directory")
	}
	for _, name := range []string{"client.crt", "client.key", "ca.crt"} {
		st, err := root.Lstat(filepath.Join(target, name))
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0400 {
			return errors.New("credential file unavailable")
		}
	}
	return nil
}

// OpenSSH remote forwards normally bind as an unprivileged guest user.
// systemd owns only the requested low loopback port and forwards it to the
// high, random loopback port of the pinned SSH connection.
func configureLowPort(ctx context.Context, f LowPortForward) error {
	if f.Port < 1 || f.Port >= 1024 || f.Upstream < 1024 || f.Upstream > 65535 {
		return errors.New("invalid privileged forward ports")
	}
	unit := "sbx-vsock-" + strconv.Itoa(f.Port)
	for _, suffix := range []string{".socket", ".service"} {
		_ = exec.CommandContext(ctx, "/usr/bin/systemctl", "stop", unit+suffix).Run()
	}
	return exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--unit="+unit,
		"--socket-property=ListenStream=127.0.0.1:"+strconv.Itoa(f.Port),
		"--property=StandardOutput=null", "--property=StandardError=null",
		"--", "/usr/lib/systemd/systemd-socket-proxyd", "127.0.0.1:"+strconv.Itoa(f.Upstream)).Run()
}

func manageProcess(ctx context.Context, c protocol.ProcessCommand) (protocol.ProcessStatus, error) {
	// A transient unit owns the cgroup and remains observable on natural exit.
	// Its lifecycle is independent of both the SSH session and the helper PID.
	unit := "sbx-" + c.ID + ".service"
	run, err := tmpfsRun()
	if err != nil {
		return protocol.ProcessStatus{}, err
	}
	defer run.Close()
	if err := privateDirectory(run, "sbx-processes", 0700); err != nil {
		return protocol.ProcessStatus{}, err
	}
	dir, err := run.OpenRoot("sbx-processes")
	if err != nil {
		return protocol.ProcessStatus{}, err
	}
	defer dir.Close()
	lock, err := dir.OpenFile(c.ID+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return protocol.ProcessStatus{}, err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return protocol.ProcessStatus{}, err
	}
	status, present, err := inspectUnit(ctx, unit)
	if err != nil {
		return status, err
	}
	stopMarker := c.ID + ".stopped"
	_, stopped := dir.Stat(stopMarker)
	switch c.Action {
	case "start":
		if c.Spec == nil {
			return status, errors.New("missing process spec")
		}
		if err := c.Spec.Validate(); err != nil {
			return status, err
		}
		if stopped == nil {
			return protocol.ProcessStatus{State: "stopped"}, nil
		}
		if present {
			return status, nil
		}
		if err := writeProcessSecrets(c.Spec.SecretFiles); err != nil {
			return status, err
		}
		args := managedUnitArgs(unit, *c.Spec)
		if err := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...).Run(); err != nil {
			if ctx.Err() != nil {
				return status, ctx.Err()
			}
			status, present, probeErr := inspectUnit(ctx, unit)
			if probeErr != nil {
				return status, probeErr
			}
			if present {
				return status, nil
			}
			now := time.Now().UTC()
			return protocol.ProcessStatus{State: "failed", Reason: "GuestProcessStartFailed", FinishedAt: &now}, nil
		}
	case "stop", "kill":
		if err := dir.WriteFile(stopMarker, nil, 0600); err != nil {
			return status, err
		}
		killSent := false
		if present && c.Action == "kill" && (status.State == "running" || status.State == "starting") {
			// RestartSec gives the explicit stop transaction time to cancel an
			// automatic restart after the cgroup has received SIGKILL.
			err = exec.CommandContext(ctx, "/usr/bin/systemctl", "kill", "--signal=SIGKILL", "--kill-whom=all", unit).Run()
			killSent = err == nil
			if !killSent {
				current, loaded, probeErr := inspectUnit(ctx, unit)
				if probeErr != nil || (loaded && current.PID != 0) {
					return status, err
				}
			}
		}
		if present {
			err = exec.CommandContext(ctx, "/usr/bin/systemctl", "stop", unit).Run()
			if err != nil {
				if _, loaded, probeErr := inspectUnit(ctx, unit); probeErr != nil || loaded {
					return status, err
				}
			}
		}
		end, loaded, err := inspectUnit(ctx, unit)
		if err != nil {
			return end, err
		}
		if !loaded {
			end = status
			if end.FinishedAt == nil {
				now := time.Now().UTC()
				end.FinishedAt = &now
			}
			killSent := false
			if killSent && status.State == "running" {
				end.Signal = "SIGKILL"
			}
		}
		end.State, end.PID = "stopped", 0
		return end, nil
	case "observe":
		return status, nil
	default:
		return status, errors.New("unsupported process command")
	}
	status, _, err = inspectUnit(ctx, unit)
	return status, err
}

func managedUnitArgs(unit string, spec protocol.ProcessRequest) []string {
	args := []string{"--quiet", "--unit=" + unit, "--uid=1000", "--gid=1000", "--service-type=exec", "--expand-environment=no",
		"--property=RemainAfterExit=yes", "--property=KillMode=control-group", "--property=OOMPolicy=kill",
		"--property=StandardOutput=null", "--property=StandardError=null", "--property=TimeoutStopSec=10s"}
	if spec.Cwd != "" {
		args = append(args, "--working-directory="+spec.Cwd)
	}
	if spec.RestartPolicy == "on-failure" {
		args = append(args, "--property=Restart=on-failure", "--property=RestartSec=5s", "--property=StartLimitIntervalSec=60s", "--property=StartLimitBurst=5")
	}
	keys := make([]string, 0, len(spec.Env))
	for k := range spec.Env {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, key := range keys {
		args = append(args, "--setenv="+key+"="+spec.Env[key])
	}
	return append(append(args, "--"), spec.Argv...)
}

func inspectUnit(ctx context.Context, unit string) (protocol.ProcessStatus, bool, error) {
	properties := "LoadState,ActiveState,SubState,Result,NRestarts,MainPID,ExecMainCode,ExecMainStatus,ExecMainStartTimestamp,ExecMainExitTimestamp"
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--property="+properties, unit)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "TZ=UTC")
	data, err := cmd.Output()
	if ctx.Err() != nil {
		return protocol.ProcessStatus{}, false, ctx.Err()
	}
	if err != nil && !strings.Contains(string(data), "LoadState=not-found") {
		return protocol.ProcessStatus{}, false, fmt.Errorf("cannot inspect guest process unit: %w", err)
	}
	status, loaded, err := parseUnitStatus(string(data))
	if err == nil && loaded && !status.OOMKilled && unitHasRestarted(string(data)) {
		journal := exec.CommandContext(ctx, "/usr/bin/journalctl", "--quiet", "--boot", "--lines=1", "--output=cat",
			"_PID=1", "UNIT="+unit, "UNIT_RESULT=oom-kill")
		if match, err := journal.Output(); err == nil {
			status.OOMKilled = len(match) != 0
		}
	}
	return status, loaded, err
}

func unitHasRestarted(data string) bool {
	for line := range strings.SplitSeq(data, "\n") {
		if value, ok := strings.CutPrefix(line, "NRestarts="); ok {
			n, err := strconv.Atoi(value)
			return err == nil && n > 0
		}
	}
	return false
}

func parseUnitStatus(raw string) (protocol.ProcessStatus, bool, error) {
	fields := map[string]string{}
	for line := range strings.SplitSeq(raw, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			fields[key] = value
		}
	}
	out := protocol.ProcessStatus{State: "unknown"}
	if fields["LoadState"] == "not-found" {
		return out, false, nil
	}
	if fields["LoadState"] != "loaded" {
		return out, false, errors.New("invalid guest process load state")
	}
	out.PID, _ = strconv.Atoi(fields["MainPID"])
	out.StartedAt = unitTimestamp(fields["ExecMainStartTimestamp"])
	out.FinishedAt = unitTimestamp(fields["ExecMainExitTimestamp"])
	out.OOMKilled = fields["Result"] == "oom-kill"
	code, _ := strconv.Atoi(fields["ExecMainStatus"])
	switch fields["ExecMainCode"] {
	case "1": // CLD_EXITED
		out.ExitCode = &code
	case "2", "3": // CLD_KILLED or CLD_DUMPED
		name := unix.SignalName(unix.Signal(code))
		if name == "" {
			name = "SIG" + strconv.Itoa(code)
		}
		out.Signal = name
	}
	switch fields["ActiveState"] {
	case "activating", "reloading":
		out.State = "starting"
	case "active":
		if fields["SubState"] == "exited" {
			out.State = "exited"
		} else {
			out.State = "running"
		}
	case "failed":
		out.State = "failed"
	case "inactive":
		if out.FinishedAt != nil {
			out.State = "exited"
		} else {
			out.State = "stopped"
		}
	case "deactivating":
		out.State = "running"
	}
	return out, true, nil
}

func unitTimestamp(v string) *time.Time {
	t, err := time.Parse("Mon 2006-01-02 15:04:05 MST", v)
	if err != nil {
		return nil
	}
	return &t
}
