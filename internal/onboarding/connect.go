package onboarding

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type Options struct {
	Server, PairID, Name, StateDir string
	LocalLimits                    protocol.NodeLimits
	Foreground                     bool
	ApprovalTimeout                time.Duration
	Progress                       io.Writer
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
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		return o, errors.New("automatic node installation currently supports macOS Apple Silicon only")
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
	if len(filepath.Join(dir, "runtime", "mac", "lima")) > 60 {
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
		return "mac-node"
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
		name = "mac-" + name
	}
	if len(name) > 48 {
		name = name[:48]
	}
	return name
}
func Connect(ctx context.Context, o Options) (Result, error) {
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
		requestCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, err = FetchJSON(requestCtx, o.HTTPClient, "GET", server+BootstrapPath, nil, &bootstrap)
		cancel()
		if err != nil {
			return result, err
		}
		if bootstrap.Version != "v1" {
			return result, errors.New("unsupported bootstrap version")
		}
		if _, err = HTTPSOrigin(bootstrap.ControlURL); err != nil {
			return result, errors.New("invalid device control endpoint")
		}
		release, err := DecodeRelease(bootstrap.Release)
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
		if e = readPrivate(filepath.Join(o.StateDir, "bootstrap.json"), &bootstrap); e != nil {
			return result, e
		}
		progress(o.Progress, "恢复已有节点接入记录，不覆盖设备身份。")
	}
	release, e := DecodeRelease(bootstrap.Release)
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
		claim := protocol.EnrollmentClaimRequest{AttemptID: attempt.AttemptID, Name: attempt.Name, OS: "darwin", Arch: "arm64", Hostname: attempt.Hostname, CSR: attempt.CSR}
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
		progress(o.Progress, "请在控制台确认这台 Mac：%s\n核对码：%s\n设备指纹：%s", attempt.Name, challenge.VerificationCode, challenge.Fingerprint)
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
	cc, e := client.New(cfg)
	if e != nil {
		return result, e
	}
	defer cc.Close()
	// Verify this exact identity is still authorized before altering any service.
	var node protocol.Node
	if e = cc.Do(ctx, "GET", "/v1/nodes/self", nil, &node, ""); e != nil {
		return result, errors.New("device authorization could not be verified; existing VM and service state preserved")
	}
	if node.ID != cfg.NodeID || node.Revoked {
		return result, errors.New("node identity is unavailable or revoked")
	}
	report := func(stage, state, message string) {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_ = cc.Do(c, "POST", "/v1/nodes/self/setup", protocol.NodeSetupStatus{Stage: stage, State: state, Message: message}, nil, "")
	}
	report("download", "running", "正在下载并校验固定版本组件")
	inst, e := install(ctx, o, attempt, release, cfg.NodeID, effective, report)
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
	if e = InstallService(ctx, inst); e != nil {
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
func install(ctx context.Context, o Options, a Attempt, r Release, nodeID string, limits protocol.NodeLimits, report func(string, string, string)) (Installation, error) {
	var inst Installation
	root := filepath.Join(o.StateDir, "releases")
	if e := privateDir(root); e != nil {
		return inst, e
	}
	dir := filepath.Join(root, r.Version)
	if e := privateDir(dir); e != nil {
		return inst, e
	}
	var required int64
	for _, item := range r.Artifacts {
		if !matchesFile(filepath.Join(dir, artifactFiles[item.Name]), item) {
			required += item.Size
		}
		if item.Name == "lima" {
			if _, e := os.Lstat(filepath.Join(dir, "lima")); errors.Is(e, os.ErrNotExist) {
				required += item.UnpackedSize
			}
		}
	}
	if e := checkSpace(o.StateDir, required, limits.MinFreeDiskGiB); e != nil {
		return inst, e
	}
	for _, item := range r.Artifacts {
		progress(o.Progress, "准备组件：%s", item.Name)
		if e := download(ctx, o.HTTPClient, item, filepath.Join(dir, artifactFiles[item.Name]), limits.MinFreeDiskGiB); e != nil {
			return inst, e
		}
		if item.Name == "lima" {
			limaDir := filepath.Join(dir, "lima")
			if _, e := os.Lstat(limaDir); errors.Is(e, os.ErrNotExist) {
				if e = checkSpace(dir, item.UnpackedSize, limits.MinFreeDiskGiB); e != nil {
					return inst, e
				}
				if e = extractLima(filepath.Join(dir, artifactFiles[item.Name]), limaDir, item.UnpackedSize); e != nil {
					return inst, e
				}
			} else if e != nil {
				return inst, e
			} else {
				marker, e := os.ReadFile(filepath.Join(limaDir, ".verified-install"))
				if e != nil || string(marker) != "hybridbox/lima/v1\n" {
					return inst, errors.New("existing Lima installation is not verified")
				}
			}
		}
	}
	report("verify", "running", "正在验证 Lima、宿主隔离和本地配置")
	if e := VerifyRuntime(ctx, filepath.Join(dir, "lima", "bin", "limactl")); e != nil {
		return inst, e
	}
	egressPolicy, e := installationEgressPolicy(a, r)
	if e != nil {
		return inst, e
	}
	if e = ensureEgressPolicy(o.StateDir, egressPolicy); e != nil {
		return inst, e
	}
	environment := r.Environment
	environment.Image = filepath.Join(dir, artifactFiles["image"])
	for name, v := range map[string]any{"environments.json": []protocol.Environment{environment}, "source-environments.json": []protocol.Environment{r.Environment}, "limits.json": limits, "relay.json": json.RawMessage(r.RelayRegion)} {
		if e := savePrivate(filepath.Join(o.StateDir, name), v); e != nil {
			return inst, e
		}
	}
	if e := privateDir(filepath.Join(o.StateDir, "logs")); e != nil {
		return inst, e
	}
	if e := privateDir(filepath.Join(o.StateDir, "secrets")); e != nil {
		return inst, e
	}
	program := filepath.Join(dir, "hbx")
	args := agentArguments(o.StateDir, dir)
	h, e := os.UserHomeDir()
	if e != nil {
		return inst, e
	}
	label := "sh.hybridbox." + nodeID
	inst = Installation{Version: r.Version, Server: a.Server, NodeID: nodeID, ReleaseDir: dir, Program: program, Arguments: args, ServiceLabel: label, ServicePath: filepath.Join(h, "Library", "LaunchAgents", label+".plist"), Limits: limits}
	if e = savePrivate(filepath.Join(o.StateDir, "installation.json"), inst); e != nil {
		return inst, e
	}
	report("verify", "complete", "组件与本地配置校验完成")
	return inst, nil
}

func agentArguments(state, dir string) []string {
	program := filepath.Join(dir, "hbx")
	return []string{program, "agent", "--config", filepath.Join(state, "node.json"), "--helper", filepath.Join(dir, artifactFiles["guest-helper"]), "--juicefs", filepath.Join(dir, artifactFiles["juicefs"]), "--runtime-state", filepath.Join(state, "runtime"), "--secrets", filepath.Join(state, "secrets"), "--environments", filepath.Join(state, "environments.json"), "--source-environments", filepath.Join(state, "source-environments.json"), "--lima", filepath.Join(dir, "lima", "bin", "limactl"), "--relay-json", filepath.Join(state, "relay.json"), "--limits-file", filepath.Join(state, "limits.json"), "--egress-policy", filepath.Join(state, "egress-policy.json"), "--poll", "5s"}
}
