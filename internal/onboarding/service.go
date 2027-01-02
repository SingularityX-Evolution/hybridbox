package onboarding

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func environment(inst Installation) []string {
	if runtime.GOOS == "linux" {
		return os.Environ()
	}
	env := os.Environ()
	out := make([]string, 0, len(env)+1)
	for _, v := range env {
		if !strings.HasPrefix(v, "PATH=") {
			out = append(out, v)
		}
	}
	return append(out, "PATH="+filepath.Join(inst.ReleaseDir, "lima", "bin")+":/usr/bin:/bin:/usr/sbin:/sbin")
}
func VerifyRuntime(ctx context.Context, lima string) error {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		return errors.New("Mac VZ requires macOS Apple Silicon")
	}
	st, e := os.Lstat(lima)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0100 == 0 {
		return errors.New("verified Lima executable is missing")
	}
	checkCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	b, e := exec.CommandContext(checkCtx, lima, "--version").Output()
	if e != nil || strings.TrimSpace(string(b)) != "limactl version 2.2.1" {
		return errors.New("Lima 2.2.1 failed its version check")
	}
	b, e = exec.CommandContext(checkCtx, "/usr/sbin/sysctl", "-n", "kern.hv_support").Output()
	if e != nil || strings.TrimSpace(string(b)) != "1" {
		return errors.New("Apple hardware virtualization is unavailable")
	}
	policy := "(version 1)(allow default)(deny network*)(allow network* (local unix-socket) (remote unix-socket))(allow network-inbound (local tcp \"localhost:60022\"))(allow network-outbound (remote tcp \"localhost:60022\"))"
	if e = exec.CommandContext(checkCtx, "/usr/bin/sandbox-exec", "-p", policy, "/usr/bin/true").Run(); e != nil {
		return errors.New("required host network isolation is unavailable; trusted-lab fallback is disabled")
	}
	for _, name := range []string{"/usr/bin/ssh", "/usr/bin/ssh-keygen"} {
		if st, e = os.Stat(name); e != nil || st.Mode().Perm()&0111 == 0 {
			return errors.New("macOS SSH client tools are missing")
		}
	}
	return nil
}
func xmlText(v string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(v))
	return b.String()
}
func validateInstallation(inst Installation) error {
	return validateService(inst, runtime.GOOS)
}
func validateService(inst Installation, platform string) error {
	if !protocol.ValidID(inst.NodeID) || !protocol.ValidID(inst.Version) || inst.ServiceLabel != "sh.hybridbox."+inst.NodeID || !filepath.IsAbs(inst.Program) || !filepath.IsAbs(inst.ReleaseDir) || !filepath.IsAbs(inst.ServicePath) || len(inst.Arguments) < 4 || inst.Arguments[0] != inst.Program || inst.Arguments[1] != "agent" {
		return errors.New("invalid node service installation")
	}
	if inst.Program != filepath.Join(inst.ReleaseDir, "hbx") {
		return errors.New("node service program is outside its release")
	}
	h, e := os.UserHomeDir()
	if e != nil {
		return e
	}
	want := filepath.Join(h, "Library", "LaunchAgents", inst.ServiceLabel+".plist")
	if platform == "linux" {
		want = linuxUnitPath(h, inst.ServiceLabel)
	}
	if inst.ServicePath != want {
		return errors.New("node service must belong to the current user's service directory")
	}
	for _, arg := range inst.Arguments {
		if strings.ContainsRune(arg, 0) || strings.ContainsAny(arg, "\r\n") {
			return errors.New("invalid service argument")
		}
	}
	return nil
}
func ServicePlist(inst Installation, state string) ([]byte, error) {
	if e := validateService(inst, "darwin"); e != nil {
		return nil, e
	}
	if !filepath.IsAbs(state) {
		return nil, errors.New("service state must be absolute")
	}
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>" + xmlText(inst.ServiceLabel) + "</string>\n<key>ProgramArguments</key><array>\n")
	for _, arg := range inst.Arguments {
		b.WriteString("<string>" + xmlText(arg) + "</string>\n")
	}
	b.WriteString("</array>\n<key>WorkingDirectory</key><string>" + xmlText(state) + "</string>\n<key>EnvironmentVariables</key><dict><key>PATH</key><string>" + xmlText(filepath.Join(inst.ReleaseDir, "lima", "bin")+":/usr/bin:/bin:/usr/sbin:/sbin") + "</string></dict>\n<key>RunAtLoad</key><true/><key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n<key>ThrottleInterval</key><integer>10</integer><key>ExitTimeOut</key><integer>30</integer><key>AbandonProcessGroup</key><true/><key>Umask</key><integer>63</integer>\n<key>StandardOutPath</key><string>" + xmlText(filepath.Join(state, "logs", "agent.out.log")) + "</string>\n<key>StandardErrorPath</key><string>" + xmlText(filepath.Join(state, "logs", "agent.err.log")) + "</string>\n</dict></plist>\n")
	return []byte(b.String()), nil
}
func launchTarget(inst Installation) string {
	return "gui/" + strconv.Itoa(os.Getuid()) + "/" + inst.ServiceLabel
}
func installationState(inst Installation) (string, error) {
	for i, arg := range inst.Arguments {
		if arg == "--config" && i+1 < len(inst.Arguments) {
			p := inst.Arguments[i+1]
			if filepath.IsAbs(p) && filepath.Base(p) == "node.json" {
				return filepath.Dir(p), nil
			}
		}
	}
	return "", errors.New("node service has no identity configuration")
}
func InstallService(ctx context.Context, inst Installation) error {
	if !SupportedTarget(runtime.GOOS, runtime.GOARCH) {
		return errors.New("unsupported node service platform")
	}
	if e := validateInstallation(inst); e != nil {
		return e
	}
	state, e := installationState(inst)
	if e != nil {
		return e
	}
	var data []byte
	if runtime.GOOS == "linux" {
		data, e = serviceUnit(inst, state)
	} else {
		data, e = ServicePlist(inst, state)
	}
	if e != nil {
		return e
	}
	if st, e := os.Lstat(inst.ServicePath); e == nil {
		if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			return errors.New("existing node service file is not a private regular file")
		}
		old, e := os.ReadFile(inst.ServicePath)
		if e != nil {
			return e
		}
		if !bytes.Equal(old, data) {
			return errors.New("existing node service configuration differs; preserve it and stop the owned service before an explicit upgrade")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	} else {
		// The user's existing service directory may be 0755; do not chmod it.
		if e = os.MkdirAll(filepath.Dir(inst.ServicePath), 0755); e != nil {
			return e
		}
		st, e := os.Lstat(filepath.Dir(inst.ServicePath))
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return errors.New("service directory must not be a symlink")
		}
		f, e := os.OpenFile(inst.ServicePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(data)
		if e == nil {
			e = f.Sync()
		}
		ce := f.Close()
		if e == nil {
			e = ce
		}
		if e != nil {
			return e
		}
	}
	if runtime.GOOS == "linux" {
		if !systemctl(ctx, "daemon-reload") || !systemctl(ctx, "enable", "--now", filepath.Base(inst.ServicePath)) {
			return errors.New("systemd user manager unavailable or could not enable the service; check systemctl --user, or resume node connect with the same --state and --foreground")
		}
		return nil
	}
	if exec.CommandContext(ctx, "/bin/launchctl", "print", launchTarget(inst)).Run() == nil {
		return nil
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	if exec.CommandContext(ctx, "/bin/launchctl", "print", domain).Run() != nil {
		return errors.New("a logged-in macOS user session is required; use --foreground only for explicit temporary operation")
	}
	if e = exec.CommandContext(ctx, "/bin/launchctl", "bootstrap", domain, inst.ServicePath).Run(); e != nil {
		return errors.New("launchd could not start the owned node service; run node doctor")
	}
	return nil
}

// Manager registration can succeed even when the executable exits immediately.
// Require the same live service PID on two checks before reclaiming old files.
func startUpgradeService(ctx context.Context, inst Installation) error {
	if err := InstallService(ctx, inst); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	last := 0
	for {
		pid := managedPID(ctx, inst)
		if pid > 0 && pid == last {
			return nil
		}
		last = pid
		select {
		case <-ctx.Done():
			return fmt.Errorf("could not verify running node service: %w", ctx.Err())
		case <-tick.C:
		}
	}
}

func managedPID(ctx context.Context, inst Installation) int {
	if runtime.GOOS == "linux" {
		out, err := exec.CommandContext(ctx, "systemctl", "--user", "show", "--property=MainPID", "--value", filepath.Base(inst.ServicePath)).Output()
		if err == nil {
			pid, _ := strconv.Atoi(strings.TrimSpace(string(out)))
			return pid
		}
		return 0
	}
	out, err := exec.CommandContext(ctx, "/bin/launchctl", "print", launchTarget(inst)).Output()
	if err == nil {
		for line := range strings.SplitSeq(string(out), "\n") {
			if value, ok := strings.CutPrefix(strings.TrimSpace(line), "pid = "); ok {
				pid, _ := strconv.Atoi(value)
				return pid
			}
		}
	}
	return 0
}

func RunForeground(ctx context.Context, inst Installation, output io.Writer) error {
	if e := validateInstallation(inst); e != nil {
		return e
	}
	state, e := installationState(inst)
	if e != nil {
		return e
	}
	c := exec.CommandContext(ctx, inst.Program, inst.Arguments[1:]...)
	c.Env = environment(inst)
	c.Dir = state
	c.Stdout = output
	c.Stderr = output
	return c.Run()
}
func ServiceAction(ctx context.Context, state, action string) error {
	abs, e := filepath.Abs(state)
	if e != nil {
		return e
	}
	unlock, e := Lock(abs)
	if e != nil {
		return e
	}
	defer unlock()
	var inst Installation
	if e = readPrivate(filepath.Join(abs, "installation.json"), &inst); e != nil {
		return e
	}
	if e = validateInstallation(inst); e != nil {
		return e
	}
	switch action {
	case "install", "start":
		return InstallService(ctx, inst)
	case "stop":
		return stopService(ctx, inst)
	default:
		return errors.New("node service requires install, start or stop")
	}
}

type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}
type Status struct {
	StateDir      string         `json:"state_dir"`
	Installed     bool           `json:"installed"`
	NodeID        string         `json:"node_id,omitempty"`
	Version       string         `json:"version,omitempty"`
	ServiceLoaded bool           `json:"service_loaded"`
	Node          *protocol.Node `json:"node,omitempty"`
	Checks        []Check        `json:"checks"`
}

func Inspect(ctx context.Context, state string, doctor bool) (Status, error) {
	abs, e := filepath.Abs(state)
	if e != nil {
		return Status{}, e
	}
	out := Status{StateDir: abs, Checks: []Check{}}
	var inst Installation
	if e = readPrivate(filepath.Join(abs, "installation.json"), &inst); e != nil {
		if errors.Is(e, os.ErrNotExist) {
			out.Checks = append(out.Checks, Check{"installation", false, "接入尚未完成；重跑原 node connect 命令可恢复"})
			return out, nil
		}
		return out, e
	}
	if e = validateInstallation(inst); e != nil {
		return out, e
	}
	out.Installed = true
	out.NodeID = inst.NodeID
	out.Version = inst.Version
	service := "launchd"
	if runtime.GOOS == "linux" {
		service = "systemd --user"
		out.ServiceLoaded = systemctl(ctx, "is-active", "--quiet", filepath.Base(inst.ServicePath))
	} else if runtime.GOOS == "darwin" {
		out.ServiceLoaded = exec.CommandContext(ctx, "/bin/launchctl", "print", launchTarget(inst)).Run() == nil
	}
	out.Checks = append(out.Checks, Check{service, out.ServiceLoaded, "用户后台服务；前台模式不注册此服务"})
	cfg, e := client.Load(filepath.Join(abs, "node.json"))
	if e != nil {
		return out, e
	}
	cc, e := client.New(cfg)
	if e != nil {
		return out, e
	}
	defer cc.Close()
	var n protocol.Node
	requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	e = cc.Do(requestCtx, "GET", "/v1/nodes/self", nil, &n, "")
	cancel()
	if e != nil {
		out.Checks = append(out.Checks, Check{"control", false, "控制面身份验证或连接失败；没有修改现有 VM"})
	} else {
		out.Node = &n
		out.Checks = append(out.Checks, Check{"control", true, "设备 mTLS 身份有效"})
	}
	if doctor {
		detail := "Lima 版本、虚拟化与宿主隔离检查通过"
		if runtime.GOOS == "linux" {
			detail = "Linux KVM 设备与宿主工具已就位，隔离和容量以 Agent 上报为准"
			e = checkLinuxPrerequisites()
		} else {
			e = VerifyRuntime(ctx, filepath.Join(inst.ReleaseDir, "lima", "bin", "limactl"))
		}
		if e != nil {
			detail = e.Error()
		}
		out.Checks = append(out.Checks, Check{"runtime", e == nil, detail})
		free, e := diskAvailable(abs)
		detail = "无法读取目标磁盘容量"
		if e == nil {
			detail = fmt.Sprintf("可用 %.2f GiB；最低保留 %d GiB", float64(free)/(1<<30), inst.Limits.MinFreeDiskGiB)
		}
		out.Checks = append(out.Checks, Check{"disk", e == nil && free >= int64(inst.Limits.MinFreeDiskGiB)<<30, detail})
	}
	return out, nil
}

func linuxUnitPath(home, label string) string {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "systemd", "user", label+".service")
}

func serviceUnit(inst Installation, state string) ([]byte, error) {
	if err := validateService(inst, "linux"); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(state) {
		return nil, errors.New("invalid Linux service state directory")
	}
	// systemd trims surrounding whitespace and joins lines ending in a backslash.
	for _, value := range append([]string{state, inst.ReleaseDir, inst.ServicePath}, inst.Arguments...) {
		if strings.ContainsAny(value, "\\\n\r\x00") || strings.TrimSpace(value) != value {
			return nil, errors.New("invalid Linux service path or argument")
		}
	}
	// ':' disables environment substitution for ExecStart. Escape systemd
	// specifiers separately, including those inside quoted arguments.
	escape := strings.NewReplacer("\"", "\\\"", "%", "%%", "\t", "\\t")
	args := make([]string, len(inst.Arguments))
	for i, arg := range inst.Arguments {
		args[i] = "\"" + escape.Replace(arg) + "\""
	}
	unit := "[Unit]\nDescription=Hybridbox node agent\n\n[Service]\nType=simple\nUMask=0077\nWorkingDirectory=" + strings.ReplaceAll(state, "%", "%%") + "\nExecStart=:" + strings.Join(args, " ") + "\nRestart=on-failure\nRestartSec=10\nKillMode=process\n\n[Install]\nWantedBy=default.target\n"
	return []byte(unit), nil
}

func systemctl(ctx context.Context, args ...string) bool {
	check, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return exec.CommandContext(check, "systemctl", append([]string{"--user"}, args...)...).Run() == nil
}

const linuxHelperPath = "/usr/local/libexec/sbx-host-helper"

func checkLinuxPrerequisites() error {
	if st, err := os.Stat("/dev/kvm"); err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return errors.New("Linux node requires /dev/kvm")
	}
	if st, err := os.Lstat(linuxHelperPath); err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
		return errors.New("administrator-installed Firecracker host helper required")
	}
	return nil
}

func stopService(ctx context.Context, inst Installation) error {
	if runtime.GOOS == "linux" {
		if !systemctl(ctx, "stop", filepath.Base(inst.ServicePath)) {
			return errors.New("could not stop the systemd user service")
		}
		return nil
	}
	if exec.CommandContext(ctx, "/bin/launchctl", "print", launchTarget(inst)).Run() != nil {
		return nil
	}
	if e := exec.CommandContext(ctx, "/bin/launchctl", "bootout", launchTarget(inst)).Run(); e != nil {
		return errors.New("could not stop the owned node Agent service")
	}
	return nil
}

// Retire only a service generated from this same installation. If the
// manager fails after the switch, node service install can recreate the unit
// from whichever generation is active, without re-enrolling the node.
func (host nodeHost) retireService(ctx context.Context, state string, old, next Installation) error {
	render := ServicePlist
	if host.platform == "linux" {
		render = serviceUnit
	}
	if _, err := render(next, state); err != nil {
		return err
	}
	st, err := os.Lstat(next.ServicePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || old.ServicePath != next.ServicePath || old.NodeID != next.NodeID {
		return errors.New("refusing to replace an unmanaged node service")
	}
	expected, err := render(old, state)
	if err != nil {
		return err
	}
	if st.Size() != int64(len(expected)) {
		return errors.New("existing node service was customized; preserve it and review before upgrading")
	}
	actual, err := os.ReadFile(old.ServicePath)
	if err != nil || !bytes.Equal(actual, expected) {
		return errors.New("existing node service was customized; preserve it and review before upgrading")
	}
	if err = host.stop(ctx, old); err != nil {
		return err
	}
	if current, err := os.Lstat(old.ServicePath); err != nil || !os.SameFile(st, current) {
		return errors.New("node service changed during upgrade")
	}
	return os.Remove(old.ServicePath)
}
