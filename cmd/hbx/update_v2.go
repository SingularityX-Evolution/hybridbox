package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/upgrader"
)

func (a *app) selfTest(args []string) error {
	fs := a.flags("self-test")
	info := currentBuildInfo()
	role := fs.String("role", "cli", "cli, daemon or agent")
	targetOS := fs.String("os", info.OS, "expected OS")
	arch := fs.String("arch", info.Arch, "expected architecture")
	want := fs.String("expect-version", version, "expected release version")
	revision := fs.String("revision", "", "expected build revision")
	a.updateGlobals(fs)
	minProtocol := fs.Int("protocol-min", 1, "minimum control protocol")
	maxProtocol := fs.Int("protocol-max", 1, "maximum control protocol")
	format := fs.Int("state-format", upgrader.Format, "required state format")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 || (*role != "cli" && *role != "daemon" && (*role != "agent" || !supportsAgent)) || *minProtocol != 1 || *maxProtocol < 1 || *maxProtocol > 65535 || *targetOS != info.OS || *arch != info.Arch || *format != upgrader.Format ||
		*want != info.Version || !releaseTag(info.Version) || (*revision != "" && (*revision != info.Revision || info.Modified)) {
		return errors.New("self-test failed: incompatible release, role, platform or state format")
	}
	if a.quiet && !a.json {
		return nil
	}
	return a.print(map[string]any{"version": info.Version, "role": *role, "os": info.OS, "arch": info.Arch, "revision": info.Revision, "state_format": *format, "protocol_min": 1, "protocol_max": 1})
}

func preflight(role string) upgrader.SelfTest {
	return func(ctx context.Context, path string, r upgrader.Release) error {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, "--quiet", "self-test", "--role", role, "--os", runtime.GOOS, "--arch", runtime.GOARCH,
			"--expect-version", r.Version, "--revision", r.Revision, "--state-format", fmt.Sprint(upgrader.Format))
		if role == "agent" {
			cmd.Args = append(cmd.Args, "--protocol-min", "1", "--protocol-max", "1")
		}
		cmd.Env = []string{"HBX_NO_UPDATE_CHECK=1"}
		if runtime.GOOS == "windows" {
			cmd.Env = append(cmd.Env, "SystemRoot="+os.Getenv("SystemRoot"))
		}
		if cmd.Run() != nil {
			return errors.New("candidate self-test failed")
		}
		return nil
	}
}

type updateOptions struct {
	agent, daemon, force, rollback, watchdog, v2 bool
	pin                                          string
	rate                                         int64
}

func (o updateOptions) enabled() bool {
	return o.agent || o.daemon || o.force || o.rollback || o.watchdog || o.v2 || o.pin != "" || o.rate != upgrader.DefaultRate
}
func (a *app) v2Flags(fs *flag.FlagSet) *updateOptions {
	o := &updateOptions{}
	fs.BoolVar(&o.v2, "v2", false, "apply a local offline-signed release")
	if supportsAgent {
		fs.BoolVar(&o.agent, "agent", false, "stage a signed compute agent update for supervised idle handover")
	}
	fs.BoolVar(&o.daemon, "daemon", false, "update the supervised creator daemon when idle")
	fs.BoolVar(&o.force, "force-active", false, "disconnect active creator egress streams and reconnect")
	fs.BoolVar(&o.rollback, "rollback", false, "request one recovery of an uncommitted transaction")
	fs.BoolVar(&o.watchdog, "watchdog", false, "run independent supervisor (--daemon -- DAEMON_OPTIONS) or recover CLI")
	fs.StringVar(&o.pin, "enroll-sha256", "", "one-time enrollment with the offline installation document fingerprint")
	fs.Int64Var(&o.rate, "bytes-per-second", upgrader.DefaultRate, "v2 download rate (0 disables throttling)")
	a.updateGlobals(fs)
	return o
}

// New boolean flags are unknown to the shared scanner. Parse any adjacent
// globals it preserved as potential values on the owning command instead.
func (a *app) updateGlobals(fs *flag.FlagSet) {
	fs.Func("config", "private client configuration", func(raw string) error {
		path, err := absoluteConfigPath(raw)
		if err != nil {
			return err
		}
		a.config, a.explicitConfig, a.implicitConfig = path, true, false
		return nil
	})
	fs.BoolVar(&a.json, "json", a.json, "emit JSON")
	for _, name := range []string{"o", "output"} {
		fs.Func(name, "json or text", func(v string) error {
			if v != "text" && v != "json" {
				return errors.New("output must be json or text")
			}
			a.json = v == "json"
			return nil
		})
	}
	fs.BoolVar(&a.quiet, "quiet", a.quiet, "suppress status")
	fs.BoolVar(&a.quiet, "q", a.quiet, "suppress status")
}
func (o updateOptions) target() upgrader.Target {
	role := "cli"
	if o.agent {
		role = "agent"
	} else if o.daemon {
		role = "daemon"
	}
	return upgrader.Target{Product: "hybridbox", Channel: "stable", Scope: "user", Role: role, OS: runtime.GOOS, Arch: runtime.GOARCH}
}
func managedExecutable(dest string) bool {
	dir := filepath.Dir(dest)
	for _, name := range []string{"enrolled", "ledger.json", "enroll.json"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return filepath.Base(filepath.Dir(dir)) == "upgrader" && (filepath.Base(dir) == "cli" || filepath.Base(dir) == "daemon" || filepath.Base(dir) == "agent")
}
func (a *app) status(phase upgrader.Phase) error {
	if a.json {
		return a.print(map[string]any{"status": phase})
	}
	if !a.quiet {
		_, err := fmt.Fprintln(a.out, phase)
		return err
	}
	return nil
}
func (a *app) warnDisconnect() {
	const msg = "Active sandbox egress streams will disconnect and reconnect through the creator daemon. Traffic will never fall back to a direct connection from the compute host."
	if a.json {
		_ = json.NewEncoder(a.errout).Encode(map[string]string{"warning": msg})
	} else {
		fmt.Fprintln(a.errout, msg)
	}
}
func (a *app) updateV2(ctx context.Context, o updateOptions, args []string) error {
	service := o.agent || o.daemon
	if o.agent && (!supportsAgent || o.daemon || o.force) || o.rate < 0 || o.force && (!o.daemon || o.rollback || o.watchdog || o.pin != "") || o.pin != "" && (o.rollback || o.watchdog) ||
		o.rollback && o.watchdog || len(args) > 0 && !(o.watchdog && service || o.agent && o.rollback) || o.watchdog && o.daemon && len(args) == 0 {
		return usageError("invalid v2 options; see hbx update --help")
	}
	home, e := os.UserHomeDir()
	if e != nil || !filepath.IsAbs(home) || os.Geteuid() == 0 || runtime.GOOS == "linux" && (home == "/opt/hybridbox" || strings.HasPrefix(home, "/opt/hybridbox/")) {
		return errors.New("v2 requires a user-owned, non-root installation")
	}
	t := o.target()
	s, e := upgrader.Open(filepath.Join(home, ".hbx", "upgrader", t.Role))
	if e != nil {
		return e
	}
	defer s.Close()
	self, err := os.Executable()
	if err != nil {
		return err
	}
	own, err := os.Stat(filepath.Dir(self))
	target, other := os.Stat(filepath.Dir(s.Path()))
	if err != nil || other != nil || os.SameFile(own, target) {
		return errors.New("run the stable updater outside the managed installation")
	}
	if o.agent && t.OS == "darwin" && (o.watchdog || o.rollback) {
		a.bindAgentGuard(ctx, s, args)
	}
	if o.watchdog && service {
		if os.Getenv(childNonce) != "" {
			return upgrader.ErrRecovery
		}
		return a.supervise(ctx, s, t, args)
	}
	if o.rollback && service {
		if st, err := s.Load(); err != nil || st.Target != t {
			return upgrader.ErrRecovery
		}
		if e = s.RequestRollback(); e != nil {
			return e
		}
		return a.status("RollbackRequested")
	}
	lock, e := s.Lock()
	if e != nil {
		return e
	}
	defer lock.Close()
	if o.pin != "" {
		if e = s.Enroll(o.pin, t, time.Now()); e != nil {
			return e
		}
		return a.status(upgrader.Idle)
	}
	st, e := s.Load()
	if e != nil || st.Target != t {
		return upgrader.ErrRecovery
	}
	if o.watchdog || o.rollback {
		if o.watchdog && (st.Journal.Phase == upgrader.Committed || st.Journal.Phase == upgrader.RolledBack) {
			if e = s.Cleanup(&st); e != nil {
				return e
			}
			return a.status(st.Journal.Phase)
		}
		if e = recoverCLI(ctx, s, &st); e != nil {
			return e
		}
		return a.status(st.Journal.Phase)
	}
	if service {
		if free, err := s.Supervise(); err == nil {
			free.Close()
			return fmt.Errorf("start hbx %s --supervise before requesting an upgrade", t.Role)
		} else if !errors.Is(err, upgrader.ErrLocked) {
			return err
		}
	}
	if o.force {
		a.warnDisconnect()
	}
	if st.Journal.Phase == upgrader.Draining && o.daemon && o.force {
		e = s.ForcePending(&st)
	} else {
		opts := upgrader.DownloadOptions{Rate: o.rate, Progress: a.updateProgress(o.daemon), ProgressLabel: "Downloading hbx " + t.Role}
		e = s.Prepare(ctx, &st, opts, o.force, preflight(t.Role))
	}
	if e != nil {
		return e
	}
	if !service && st.Journal.Phase == upgrader.Draining {
		if e = applyCLI(ctx, s, &st); e != nil {
			return e
		}
	}
	return a.status(st.Journal.Phase)
}

func applyCLI(ctx context.Context, s *upgrader.StateStore, st *upgrader.State) error {
	e := s.Switch(st, upgrader.SystemClock, time.Now())
	if e == nil {
		e = preflight("cli")(ctx, s.Path(), st.Highest)
	}
	if e == nil {
		return s.CommitCLI(st)
	}
	if st.Journal.Phase == upgrader.Draining {
		return e
	}
	return errors.Join(e, recoverCLI(ctx, s, st))
}
func recoverCLI(ctx context.Context, s *upgrader.StateStore, st *upgrader.State) error {
	stamp, e := upgrader.SystemClock()
	if e != nil {
		return e
	}
	if e = s.Rollback(st, stamp); e != nil {
		return e
	}
	if preflight("cli")(ctx, s.Path(), st.Current) != nil {
		return s.Manual(st)
	}
	return s.CommitCLI(st)
}
