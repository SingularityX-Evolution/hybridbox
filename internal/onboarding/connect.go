package onboarding

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/dlprogress"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type Options struct {
	Server, PairID, Name, StateDir string
	ReleaseSHA256                  string
	Upgrade                        bool
	LocalLimits                    protocol.NodeLimits
	Foreground                     bool
	ApprovalTimeout                time.Duration
	Progress                       io.Writer
	DisableDownloadProgress        bool
	HTTPClient                     *http.Client
}
type Result struct {
	NodeID     string `json:"node_id"`
	Name       string `json:"name"`
	StateDir   string `json:"state_dir"`
	ConfigPath string `json:"config_path"`
	Service    string `json:"service"`
	Phase      string `json:"phase"`
	Message    string `json:"message,omitempty"`
}

func progress(w io.Writer, format string, args ...any) {
	if w != nil {
		_, _ = fmt.Fprintf(w, format+"\n", args...)
	}
}
func normalizeOptions(o Options) (Options, error) {
	if !SupportedTarget(runtime.GOOS, runtime.GOARCH) {
		return o, errors.New("node installation requires macOS arm64 or Linux amd64/arm64")
	}
	if o.StateDir == "" {
		var e error
		o.StateDir, e = DefaultStateDir()
		if e != nil {
			return o, e
		}
	}
	dir, e := filepath.Abs(o.StateDir)
	if e != nil {
		return o, e
	}
	o.StateDir = dir
	// Runtime Lima names and control sockets must fit macOS sockaddr_un.
	if runtime.GOOS == "darwin" && len(filepath.Join(dir, "runtime", "mac", "lima")) > 60 {
		return o, errors.New("node state path is too long for Lima sockets; choose a shorter --state directory")
	}
	if o.ApprovalTimeout == 0 {
		o.ApprovalTimeout = 15 * time.Minute
	}
	if o.ApprovalTimeout < time.Second || o.ApprovalTimeout > time.Hour {
		return o, errors.New("approval timeout must be between one second and one hour")
	}
	if o.HTTPClient == nil {
		o.HTTPClient = PublicClient()
	}
	if o.LocalLimits == (protocol.NodeLimits{}) {
		o.LocalLimits = protocol.DefaultNodeLimits()
	}
	if e = o.LocalLimits.Validate(); e != nil {
		return o, e
	}
	return o, nil
}
func Hostname() string {
	h, e := os.Hostname()
	if e != nil || h == "" {
		return runtime.GOOS + "-node"
	}
	if len(h) > 200 {
		return h[:200]
	}
	return h
}
func NodeName(h string) string {
	h = strings.ToLower(h)
	var out strings.Builder
	for _, r := range h {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			out.WriteRune(r)
		} else {
			out.WriteByte('-')
		}
	}
	name := strings.Trim(out.String(), "-")
	if name == "" || name[0] < 'a' || name[0] > 'z' {
		if runtime.GOOS == "linux" {
			name = "linux-" + name
		} else {
			name = "mac-" + name
		}
	}
	if len(name) > 48 {
		name = name[:48]
	}
	return name
}

type nodeHost struct {
	platform, arch string
	verify         func(context.Context, string) error
	start, stop    func(context.Context, Installation) error
}

func Connect(ctx context.Context, o Options) (Result, error) {
	host := nodeHost{platform: runtime.GOOS, arch: runtime.GOARCH, verify: VerifyRuntime, start: InstallService, stop: stopService}
	return host.connect(ctx, o)
}

func (host nodeHost) connect(ctx context.Context, o Options) (Result, error) {
	platform, arch := host.platform, host.arch
	var result Result
	o, e := normalizeOptions(o)
	if e != nil {
		return result, e
	}
	unlock, e := Lock(o.StateDir)
	if e != nil {
		return result, e
	}
	defer unlock()
	if o.Upgrade {
		return host.upgrade(ctx, o)
	}
	var attempt Attempt
	var bootstrap Bootstrap
	attemptPath := filepath.Join(o.StateDir, "enrollment-attempt.json")
	e = readPrivate(attemptPath, &attempt)
	if errors.Is(e, os.ErrNotExist) {
		if _, err := os.Lstat(filepath.Join(o.StateDir, "node.json")); err == nil {
			return result, errors.New("existing enrolled node has no onboarding record; use its existing identity and service configuration")
		}
		server, err := HTTPSOrigin(o.Server)
		if err != nil {
			return result, err
		}
		if !protocol.ValidID(o.PairID) {
			return result, errors.New("node connect requires the pair ID copied from Add Node")
		}
		hostname := Hostname()
		if o.Name == "" {
			o.Name = NodeName(hostname)
		}
		if !protocol.ValidID(o.Name) {
			return result, errors.New("invalid node name")
		}
		progress(o.Progress, "正在检查发布包与服务器身份…")
		bootstrap, err = fetchBootstrap(ctx, o, server, platform, arch)
		if err != nil {
			return result, err
		}
		release, err := hostRelease(bootstrap.Release, platform, arch)
		if err != nil {
			return result, err
		}
		attempt, err = newAttempt(server, o.PairID, o.Name, hostname, bootstrap, release)
		if err != nil {
			return result, err
		}
		// An incomplete write never loses the key: it lives inside one atomic,
		// private attempt record before the first claim reaches the server.
		if err = savePrivate(filepath.Join(o.StateDir, "bootstrap.json"), bootstrap); err != nil {
			return result, err
		}
		if err = savePrivate(attemptPath, attempt); err != nil {
			return result, err
		}
	} else if e != nil {
		return result, e
	} else {
		if o.Server != "" {
			server, err := HTTPSOrigin(o.Server)
			if err != nil {
				return result, err
			}
			if server != attempt.Server {
				return result, errors.New("this state belongs to a different server; use a different --state")
			}
		}
		if e = readPrivate(filepath.Join(o.StateDir, "bootstrap.json"), &bootstrap); e != nil {
			return result, e
		}
		if e = verifyReleaseHash(bootstrap.Release, o.ReleaseSHA256); e != nil {
			return result, e
		}
		if o.PairID != "" && o.PairID != attempt.SessionID {
			if !protocol.ValidID(o.PairID) {
				return result, errors.New("invalid pairing ID")
			}
			// A fresh administrator approval may repair an expired attempt or
			// certificate, but it never rotates the local private key or NodeID.
			attempt.SessionID = o.PairID
			attempt.AttemptID = protocol.NewID("attempt")
			attempt.NeedsApproval = true
			if e = savePrivate(attemptPath, attempt); e != nil {
				return result, e
			}
			progress(o.Progress, "使用原设备密钥申请重新确认；保留既有节点和 VM 关联。")
		}
		progress(o.Progress, "恢复已有节点接入记录，不覆盖设备身份。")
	}
	release, e := hostRelease(bootstrap.Release, platform, arch)
	if e != nil {
		return result, e
	}
	if e = checkPinned(attempt, bootstrap, release); e != nil {
		return result, e
	}
	cfg, e := client.Load(filepath.Join(o.StateDir, "node.json"))
	var approved protocol.NodeLimits
	if errors.Is(e, os.ErrNotExist) || (e == nil && attempt.NeedsApproval) {
		key, err := keyFromAttempt(attempt)
		if err != nil {
			return result, err
		}
		claim := protocol.EnrollmentClaimRequest{AttemptID: attempt.AttemptID, Name: attempt.Name, OS: release.OS, Arch: release.Arch, Hostname: attempt.Hostname, CSR: attempt.CSR}
		var challenge protocol.EnrollmentChallenge
		requestCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, err = FetchJSON(requestCtx, o.HTTPClient, "POST", attempt.Server+PairPath+attempt.SessionID+"/claims", claim, &challenge)
		cancel()
		if err != nil {
			return result, err
		}
		if challenge.SessionID != attempt.SessionID || challenge.AttemptID != attempt.AttemptID || challenge.Challenge == "" {
			return result, errors.New("enrollment challenge does not match this attempt")
		}
		progress(o.Progress, "请在控制台确认这台计算节点：%s\n核对码：%s\n设备指纹：%s", attempt.Name, challenge.VerificationCode, challenge.Fingerprint)
		progress(o.Progress, "本机硬上限：%d vCPU / %d MiB / %d 台 VM；磁盘预算 %d GiB，至少保留 %d GiB。", o.LocalLimits.MaxVCPU, o.LocalLimits.MaxMemoryMiB, o.LocalLimits.MaxVMs, o.LocalLimits.MaxDiskGiB, o.LocalLimits.MinFreeDiskGiB)
		exchange := protocol.EnrollmentExchangeRequest{AttemptID: attempt.AttemptID, Challenge: challenge.Challenge, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, protocol.EnrollmentProof(attempt.SessionID, attempt.AttemptID, challenge.Challenge)))}
		approvalCtx, cancel := context.WithTimeout(ctx, o.ApprovalTimeout)
		defer cancel()
		for {
			var reply protocol.EnrollmentExchangeResponse
			requestCtx, done := context.WithTimeout(approvalCtx, 30*time.Second)
			code, err := FetchJSON(requestCtx, o.HTTPClient, "POST", attempt.Server+PairPath+attempt.SessionID+"/exchange", exchange, &reply)
			done()
			if err != nil {
				return result, err
			}
			if code == http.StatusOK && reply.State == "enrolled" && reply.Enrollment != nil {
				if err = reply.Limits.Validate(); err != nil {
					return result, err
				}
				approved = reply.Limits
				if err = savePrivate(filepath.Join(o.StateDir, "approved-limits.json"), approved); err != nil {
					return result, err
				}
				if err = saveIdentity(o.StateDir, attempt, bootstrap, *reply.Enrollment); err != nil {
					return result, err
				}
				attempt.NeedsApproval = false
				if err = savePrivate(attemptPath, attempt); err != nil {
					return result, err
				}
				cfg, err = client.Load(filepath.Join(o.StateDir, "node.json"))
				if err != nil {
					return result, err
				}
				break
			}
			if code != http.StatusAccepted || reply.State != "waiting_approval" {
				return result, errors.New("unexpected enrollment state")
			}
			select {
			case <-approvalCtx.Done():
				return result, errors.New("approval wait ended; rerun the same command to resume without replacing identity")
			case <-time.After(2 * time.Second):
			}
		}
	} else if e != nil {
		return result, e
	} else {
		if e = readPrivate(filepath.Join(o.StateDir, "approved-limits.json"), &approved); e != nil {
			return result, e
		}
	}
	if cfg.URL != attempt.ControlURL || cfg.Token != "" {
		return result, errors.New("existing device configuration does not match pinned enrollment")
	}
	effective := lowerLimits(approved, o.LocalLimits)
	cc, e := authorizedNode(ctx, cfg)
	if e != nil {
		return result, e
	}
	defer cc.Close()
	report := setupReporter(ctx, cc)
	report("download", "running", "正在下载并校验固定版本组件")
	inst, e := host.install(ctx, o, attempt, release, cfg.NodeID, effective, report, o.StateDir)
	if e != nil {
		report("verify", "failed", safeInstallError(e))
		return result, e
	}
	result = Result{NodeID: cfg.NodeID, Name: attempt.Name, StateDir: o.StateDir, ConfigPath: filepath.Join(o.StateDir, "node.json"), Service: inst.ServiceLabel, Phase: "installed"}
	if o.Foreground {
		report("runtime_check", "running", "Agent 前台运行；关闭终端后会离线")
		progress(o.Progress, "Agent 前台启动；关闭终端会停止管理连接。")
		return result, RunForeground(ctx, inst, o.Progress)
	}
	report("install_service", "running", "正在安装当前登录用户的后台服务")
	if e = host.start(ctx, inst); e != nil {
		report("install_service", "failed", safeInstallError(e))
		return result, e
	}
	report("install_service", "complete", "后台服务已启动；等待真实运行时检查")
	progress(o.Progress, "后台服务已启动；可关闭安装终端。正在等待 Agent 上报…")
	deadline := time.NewTimer(90 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(2 * time.Second)
	defer poll.Stop()
	for {
		var observed protocol.Node
		checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := cc.Do(checkCtx, "GET", "/v1/nodes/self", nil, &observed, "")
		cancel()
		if err == nil && !observed.LastSeen.IsZero() && time.Since(observed.LastSeen) < 30*time.Second && len(observed.Capabilities) > 0 {
			result.Phase = "connected"
			result.Message = "节点已连接；控制台会分别显示运行时、容量与访问通路检查结果。"
			if observed.Status != nil {
				result.Phase = observed.Status.Phase
				result.Message = observed.Status.Reason
			}
			report("runtime_check", "complete", "Agent 已上报真实检查结果")
			progress(o.Progress, "节点 %s 已接入。状态：%s", cfg.NodeID, result.Phase)
			return result, nil
		}
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case <-deadline.C:
			result.Message = "后台服务已安装，但尚未收到有效 Agent 心跳；运行 hbx node doctor 检查。"
			return result, errors.New(result.Message)
		case <-poll.C:
		}
	}
}
func lowerLimits(a, b protocol.NodeLimits) protocol.NodeLimits {
	return protocol.NodeLimits{VMLimits: a.VMLimits.Intersect(b.VMLimits), MaxVCPU: min(a.MaxVCPU, b.MaxVCPU), MaxMemoryMiB: min(a.MaxMemoryMiB, b.MaxMemoryMiB), MaxDiskGiB: min(a.MaxDiskGiB, b.MaxDiskGiB), MinFreeDiskGiB: max(a.MinFreeDiskGiB, b.MinFreeDiskGiB), MaxVMs: min(a.MaxVMs, b.MaxVMs)}
}

func setupReporter(ctx context.Context, cc *client.Client) func(string, string, string) {
	return func(stage, state, message string) {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_ = cc.Do(c, "POST", "/v1/nodes/self/setup", protocol.NodeSetupStatus{Stage: stage, State: state, Message: message}, nil, "")
	}
}

func safeInstallError(e error) string {
	// Server-side progress intentionally excludes local paths and HTTP bodies.
	if strings.Contains(e.Error(), "SHA256") || strings.Contains(e.Error(), "signature") {
		return "组件签名或摘要校验失败；请在目标机器检查 node doctor"
	}
	if strings.Contains(e.Error(), "GiB") {
		return "目标机器磁盘空间不足；请查看 CLI 显示的实际容量"
	}
	return "安装未完成；请在目标机器运行 node doctor 查看脱敏检查结果"
}
func (host nodeHost) install(ctx context.Context, o Options, a Attempt, r Release, nodeID string, limits protocol.NodeLimits, report func(string, string, string), metadata string) (Installation, error) {
	var inst Installation
	root := filepath.Join(o.StateDir, "releases")
	if e := privateDir(root); e != nil {
		return inst, e
	}
	dir := filepath.Join(root, r.Version)
	if e := privateDir(dir); e != nil {
		return inst, e
	}
	files := knownArtifactFiles(r.OS, r.Arch)
	if r.OS == "darwin" && r.Environment.ID == "debian-slim-"+r.Arch {
		files["image"] = "debian-slim.img"
	}
	if err := prepareComponents(ctx, o, r, dir, files, limits, report); err != nil {
		return inst, err
	}
	if r.OS == "darwin" {
		report("verify", "running", "正在验证 Lima、宿主隔离和本地配置")
		if e := host.verify(ctx, filepath.Join(dir, "lima", "bin", "limactl")); e != nil {
			return inst, e
		}
	} else {
		report("verify", "running", "正在验证 Linux 组件与本地配置，KVM 和宿主隔离由 Agent 探测")
	}
	egressPolicy, e := installationEgressPolicy(a, r)
	if e != nil {
		return inst, e
	}
	if e = ensureEgressPolicy(o.StateDir, egressPolicy); e != nil {
		return inst, e
	}
	environment := r.Environment
	source := r.Environment
	environment.Image = filepath.Join(dir, files["image"])
	if r.OS == "linux" {
		environment.Image = r.hostFile("image")
		environment.Kernel = r.hostFile("kernel")
		// Legacy control reconstructs the plain kernel URL from the image.
		// Keep the actual public URL when the kernel itself is compressed.
		if environment.Kernel == LinuxKernelPath && !strings.HasSuffix(source.Kernel, ".zst") {
			source.Kernel = environment.Kernel
		}
	}
	if err := installCatalog(metadata, environment, source); err != nil {
		return inst, err
	}
	if !o.Upgrade {
		if e := savePrivate(filepath.Join(o.StateDir, "limits.json"), limits); e != nil {
			return inst, e
		}
	}
	if e := savePrivate(filepath.Join(metadata, "relay.json"), json.RawMessage(r.RelayRegion)); e != nil {
		return inst, e
	}
	if e := privateDir(filepath.Join(o.StateDir, "logs")); e != nil {
		return inst, e
	}
	if e := privateDir(filepath.Join(o.StateDir, "secrets")); e != nil {
		return inst, e
	}
	program := filepath.Join(dir, "hbx")
	args := targetArguments(o.StateDir, dir, r)
	h, e := os.UserHomeDir()
	if e != nil {
		return inst, e
	}
	label := "sh.hybridbox." + nodeID
	inst = Installation{Version: r.Version, Server: a.Server, NodeID: nodeID, ReleaseDir: dir, Program: program, Arguments: args, ServiceLabel: label, ServicePath: filepath.Join(h, "Library", "LaunchAgents", label+".plist"), Limits: limits}
	if r.OS == "linux" {
		inst.ServicePath = linuxUnitPath(h, label)
	}
	if e = savePrivate(filepath.Join(metadata, "installation.json"), inst); e != nil {
		return inst, e
	}
	report("verify", "complete", "组件与本地配置校验完成")
	return inst, nil
}

func prepareComponents(ctx context.Context, o Options, r Release, dir string, files map[string]string, limits protocol.NodeLimits, report func(string, string, string)) error {
	artifacts := slices.Clone(r.Artifacts)
	slices.SortFunc(artifacts, func(a, b Artifact) int { return strings.Compare(a.Name, b.Name) })
	var required int64
	var hostStageErr error
	pending := artifacts[:0]
	for _, item := range artifacts {
		if item.Name == "toolchains" {
			continue
		}
		if r.OS == "linux" && (item.Name == "image" || item.Name == "kernel" || item.Name == "firecracker-helper") {
			// The privileged runtime accepts only root-owned host components.
			// Never write or elevate privileges to replace those files here.
			host := r.hostFile(item.Name)
			if matchesFile(host, item.installed()) {
				continue
			}
			_, hostErr := os.Lstat(host)
			_, helperErr := os.Lstat(linuxHelperPath)
			if !o.Upgrade && errors.Is(hostErr, os.ErrNotExist) && errors.Is(helperErr, os.ErrNotExist) {
				// Transport-only enrollment remains available without a host helper.
				progress(o.Progress, "缺少 Linux 宿主工具和 %s，节点仅可接入和探测。请管理员按签名清单预置文件后重新检查。", host)
				if item.Format != "zst" {
					continue
				}
			} else {
				resume := "node connect"
				if o.Upgrade {
					resume += " --upgrade"
				}
				hostStageErr = errors.Join(hostStageErr, fmt.Errorf("ask the host administrator to stage the signed %s at %s with its matching SHA256, then resume %s", item.Name, host, resume))
				if item.Format != "zst" && !o.Upgrade {
					return hostStageErr
				}
			}
			// Stage components privately. Never configure the privileged
			// helper to boot from this user-writable directory.
			progress(o.Progress, "将暂存到 %s，宿主机文件 %s 仍需管理员安装。", filepath.Join(dir, files[item.Name]), host)
		}
		pending = append(pending, item)
		if !matchesFile(filepath.Join(dir, files[item.Name]), item.installed()) {
			required += item.reservation()
		}
		if item.Name == "lima" {
			if _, e := os.Lstat(filepath.Join(dir, "lima")); errors.Is(e, os.ErrNotExist) {
				required += item.UnpackedSize
			}
		}
	}
	if e := checkSpace(o.StateDir, required, limits.MinFreeDiskGiB); e != nil {
		return e
	}
	// Keep slow setup requests off the download path. Drain the worker before
	// changing stages so old progress cannot overwrite a verification result.
	updates := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var last time.Time
		for message := range updates {
			if time.Since(last) >= 3*time.Second {
				last = time.Now()
				report("download", "running", message)
			}
		}
	}()
	defer func() { close(updates); <-done }()
	// Keep pairing codes and foreground service output on their original writer.
	out := o.Progress
	if o.DisableDownloadProgress {
		out = nil
	}
	for i, item := range pending {
		progress(out, "准备组件：%s", item.Name)
		label := fmt.Sprintf("%s (%d/%d)", item.Name, i+1, len(pending))
		opts := downloadOptions{backoff: time.Second, out: out, label: label}
		if report != nil {
			opts.onStatus = func(s dlprogress.Snapshot) {
				message := "正在下载 " + label + "：" + s.StringFor(dlprogress.LocaleZH)
				if len(message) > 200 || strings.IndexFunc(message, unicode.IsControl) >= 0 {
					return
				}
				select {
				case updates <- message:
				default:
				}
			}
		}
		if e := opts.download(ctx, o.HTTPClient, item, filepath.Join(dir, files[item.Name]), limits.MinFreeDiskGiB); e != nil {
			return e
		}
		if item.Name == "lima" {
			limaDir := filepath.Join(dir, "lima")
			if _, e := os.Lstat(limaDir); errors.Is(e, os.ErrNotExist) {
				if e = checkSpace(dir, item.UnpackedSize, limits.MinFreeDiskGiB); e != nil {
					return e
				}
				if e = extractLima(filepath.Join(dir, files[item.Name]), limaDir, item.UnpackedSize); e != nil {
					return e
				}
			} else if e != nil {
				return e
			} else {
				marker, e := os.ReadFile(filepath.Join(limaDir, ".verified-install"))
				if e != nil || string(marker) != "hybridbox/lima/v1\n" {
					return errors.New("existing Lima installation is not verified")
				}
			}
		}
	}
	return hostStageErr
}

func targetArguments(state, dir string, r Release) []string {
	files := knownArtifactFiles(r.OS, r.Arch)
	program := filepath.Join(dir, "hbx")
	args := []string{program, "agent", "--config", filepath.Join(state, "node.json"), "--helper", filepath.Join(dir, files["guest-helper"]), "--runtime-state", filepath.Join(state, "runtime"), "--secrets", filepath.Join(state, "secrets"), "--environments", filepath.Join(state, "environments.json"), "--source-environments", filepath.Join(state, "source-environments.json")}
	for _, item := range r.Artifacts {
		if item.Name == "juicefs" {
			archive := filepath.Join(dir, files[item.Name])
			if matchesFile(archive, item) {
				args = append(args, "--juicefs", archive)
			}
		}
	}
	if r.OS == "darwin" {
		args = append(args, "--lima", filepath.Join(dir, "lima", "bin", "limactl"))
	} else {
		args = append(args, "--host-helper", linuxHelperPath)
	}
	return append(args, "--relay-json", filepath.Join(state, "relay.json"), "--limits-file", filepath.Join(state, "limits.json"), "--egress-policy", filepath.Join(state, "egress-policy.json"), "--poll", "5s")
}

func authorizedNode(ctx context.Context, cfg client.Config) (*client.Client, error) {
	cc, e := client.New(cfg)
	if e != nil {
		return nil, e
	}

	// Verify this exact identity is still authorized before altering any service.
	var node protocol.Node
	if e = cc.Do(ctx, "GET", "/v1/nodes/self", nil, &node, ""); e != nil {
		cc.Close()
		return nil, errors.New("device authorization could not be verified; existing VM and service state preserved")
	}
	if node.ID != cfg.NodeID || node.Revoked {
		cc.Close()
		return nil, errors.New("node identity is unavailable or revoked")
	}
	return cc, nil
}

func verifyReleaseHash(release SignedRelease, expected string) error {
	if expected != "" {
		envelope, err := release.CanonicalJSON()
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(envelope)) != expected {
			return errors.New("bootstrap does not match the installer release SHA256")
		}
	}
	return nil
}

func fetchBootstrap(ctx context.Context, o Options, server, platform, arch string) (Bootstrap, error) {
	var bootstrap Bootstrap
	requestCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	// Old Mac-only gateways reject every query. Their primary release
	// remains the default for Darwin. Linux always selects an explicit target.
	endpoint := server + BootstrapPath
	if o.Upgrade || platform == "linux" || o.ReleaseSHA256 != "" {
		endpoint += "?os=" + platform + "&arch=" + arch
	}
	_, err := FetchJSON(requestCtx, o.HTTPClient, "GET", endpoint, nil, &bootstrap)
	cancel()
	if err != nil {
		return bootstrap, err
	}
	if bootstrap.Version != "v1" {
		return bootstrap, errors.New("unsupported bootstrap version")
	}
	if _, err = HTTPSOrigin(bootstrap.ControlURL); err != nil {
		return bootstrap, errors.New("invalid device control endpoint")
	}
	if selected, ok := bootstrap.Releases[platform+"/"+arch]; ok {
		bootstrap.Release = selected
	}
	bootstrap.Releases, bootstrap.SupportedTargets = nil, nil
	return bootstrap, verifyReleaseHash(bootstrap.Release, o.ReleaseSHA256)
}
