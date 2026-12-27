package firecracker

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
)

type upgradeRunner struct {
	model             protocol.Sandbox
	want, installed   string
	machines, uploads int
	failUpload        bool
	calls             []string
	proof             string
}

func (r *upgradeRunner) Run(_ context.Context, _ []string, input []byte, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	if name == "ssh" {
		r.uploads++
		if r.failUpload {
			return nil, errors.New("interrupted helper upload")
		}
		sum := sha256.Sum256(input)
		r.installed = hex.EncodeToString(sum[:])
		return []byte(r.installed + "  /usr/local/bin/sbx-guest-helper\n"), nil
	}
	if name != "sudo" || strings.Join(args, " ") != "-n /usr/local/libexec/sbx-host-helper" {
		return nil, errors.New("unapproved host helper invocation")
	}
	var req Request
	if err := json.Unmarshal(input, &req); err != nil {
		return nil, err
	}
	resp := Response{State: protocol.RuntimeState{ID: req.ID, State: "running", BootID: "same-boot"}}
	switch req.Action {
	case "create", "start":
		if !runtimeutil.ValidSHA(req.HelperSHA256) {
			return nil, errors.New("missing desired helper digest")
		}
		if r.model.ID == "" {
			r.machines++
		} else if !runtimeutil.SameMachine(r.model, req.Sandbox) {
			resp.Error = "immutable machine conflict"
			break
		}
		r.model, r.want = req.Sandbox, req.HelperSHA256
		if r.proof != "" {
			resp.VerifiedHelperSHA256 = r.proof
			resp.State.Ready = true
		}
	case "inspect":
		resp.State.Ready = r.installed != "" && r.installed == r.want
	case "endpoint":
		resp.Endpoint = protocol.GuestEndpoint{Address: "172.31.0.2:2222", User: "sbx", PrivateKeyPath: "/owned/user_key", KnownHostsPath: "/owned/known_hosts"}
	default:
		return nil, errors.New("unexpected action")
	}
	return json.Marshal(resp)
}

func TestSeededStartupRequiresMatchingDigestEvidence(t *testing.T) {
	s := upgradeFixture(t)
	helper, err := runtimeutil.LoadGuestHelper(s.Environment.HelperPath, s.Environment.Arch)
	if err != nil {
		t.Fatal(err)
	}
	for _, proof := range []string{"", strings.Repeat("a", 64), helper.SHA256} {
		r := &upgradeRunner{proof: proof}
		a := New(Config{Runner: r})
		a.cow.Store(protocol.CoWModeOverlayRO)
		state, err := a.Create(t.Context(), s)
		if err != nil || !state.Ready {
			t.Fatal(state, err)
		}
		if proof == helper.SHA256 {
			if len(r.calls) != 1 {
				t.Fatal("matching proof required a second SSH connection")
			}
		} else if r.uploads != 1 || r.installed != helper.SHA256 {
			t.Fatal("skipped upgrade without a verified digest")
		}
	}
}

func TestImageBindingFailsClosedWithoutVerity(t *testing.T) {
	h := Helper{Config: HostConfig{StateDir: t.TempDir()}}
	path := filepath.Join(h.Config.StateDir, "base")
	original := ImageDigest([]byte("base"))
	if err := os.WriteFile(path, []byte("edit"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if verityDigest(f) != "" {
		t.Fatal("ordinary mutable file has verity identity")
	}
	if err := runtimeutil.AtomicWrite(filepath.Join(h.Config.StateDir, "verified-images", original), []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := h.verifyImage(f, original, verityDigest(f)); err == nil {
		t.Fatal("accepted stale binding for mutable file")
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	if err := h.verifyImage(f, original, strings.Repeat("b", 64)); err == nil {
		t.Fatal("accepted binding for another sealed image")
	}
}

func upgradeFixture(t *testing.T) protocol.Sandbox {
	t.Helper()
	path := filepath.Join(t.TempDir(), "helper")
	b := make([]byte, 64)
	copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(b[16:], 2)
	binary.LittleEndian.PutUint16(b[18:], 183)
	binary.LittleEndian.PutUint32(b[20:], 1)
	binary.LittleEndian.PutUint16(b[52:], 64)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	return protocol.Sandbox{ID: "s-upgrade", Name: "upgrade", NodeID: "n-one", Project: "p", Owner: "alice", Runtime: "linux-firecracker", Environment: protocol.Environment{ID: "ubuntu", Arch: "arm64", Image: "/images/rootfs", ImageSHA256: strings.Repeat("a", 64), Kernel: "/images/kernel", KernelSHA256: strings.Repeat("b", 64), HelperPath: path}, WorkDiskID: "w-one", Resources: protocol.Resources{VCPU: 2, MemoryMiB: 2048, DiskGiB: 1}}
}

func TestAdapterUpgradeDoesNotRecreateVMAndInterruptedUploadStaysUnready(t *testing.T) {
	s := upgradeFixture(t)
	r := &upgradeRunner{}
	a := New(Config{Runner: r})
	ctx := context.Background()
	if state, err := a.Create(ctx, s); err != nil || !state.Ready {
		t.Fatalf("create: %+v %v", state, err)
	}
	bytes, _ := os.ReadFile(s.Environment.HelperPath)
	s.Environment.HelperPath += "-release-next"
	if err := os.WriteFile(s.Environment.HelperPath, append(bytes, []byte("new release")...), 0600); err != nil {
		t.Fatal(err)
	}
	r.failUpload = true
	if state, err := a.Start(ctx, s); err == nil || state.Ready {
		t.Fatalf("failed upgrade: %+v %v", state, err)
	}
	a = New(Config{Runner: r})
	if state, err := a.Inspect(ctx, s.ID); err != nil || state.Ready {
		t.Fatalf("old helper was ready: %+v %v", state, err)
	}
	r.failUpload = false
	if state, err := a.Create(ctx, s); err != nil || !state.Ready || state.BootID != "same-boot" {
		t.Fatalf("retry: %+v %v", state, err)
	}
	if r.machines != 1 || r.installed != r.want || r.model.Environment.HelperPath != s.Environment.HelperPath {
		t.Fatal("upgrade changed VM identity or lost verified helper version")
	}
	beforeCalls := len(r.calls)
	s.Environment.HelperPath += "-missing"
	if _, err := a.Start(ctx, s); err == nil || len(r.calls) != beforeCalls {
		t.Fatal("invalid helper reached privileged host boundary")
	}
}

func TestPrivilegedHelperJournalsDigestWithoutReadingAgentPath(t *testing.T) {
	s := upgradeFixture(t)
	h := Helper{Config: HostConfig{StateDir: t.TempDir()}}
	record := fcRecord{Sandbox: s, Name: runtimeutil.ShortID("s", s.ID)}
	req := Request{Action: "start", Sandbox: s, HelperSHA256: strings.Repeat("d", 64)}
	// No file exists here: the privileged host must never read this agent path.
	req.Sandbox.Environment.HelperPath = "/agent/approved/new-release/helper"
	updated, err := h.prepareHelperUpdate(record, req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.read(s.ID)
	if err != nil || got.HelperSHA256 != req.HelperSHA256 || got.Sandbox.Environment.HelperPath != req.Sandbox.Environment.HelperPath {
		t.Fatal("helper update intent not durable", got, err)
	}
	req.Sandbox.Owner = "other-user"
	if _, err = h.prepareHelperUpdate(updated, req); err == nil {
		t.Fatal("helper upgrade changed machine owner")
	}
	req.Sandbox = updated.Sandbox
	req.HelperSHA256 = "invalid"
	if _, err = h.prepareHelperUpdate(updated, req); err == nil {
		t.Fatal("invalid helper digest persisted")
	}
	got, err = h.read(s.ID)
	if err != nil || got.HelperSHA256 != updated.HelperSHA256 {
		t.Fatal("rejected upgrade changed persistent record")
	}
}

type sizingHelperRunner struct {
	response Response
	request  Request
}

func (r *sizingHelperRunner) Run(_ context.Context, _ []string, input []byte, _ string, _ ...string) ([]byte, error) {
	if err := json.Unmarshal(input, &r.request); err != nil {
		return nil, err
	}
	return json.Marshal(r.response)
}

func TestResizeAdapterMixedHostHelperVersions(t *testing.T) {
	original := upgradeFixture(t)
	target := protocol.VMSizing{VCPU: 4, MemoryMiB: 3072}
	older := &sizingHelperRunner{response: Response{Error: "unsupported helper action"}}
	a := New(Config{Runner: older})
	if _, err := a.ResizeStopped(context.Background(), original, target, false); err == nil || errors.Is(err, protocol.ErrResizeRejected) {
		t.Fatalf("an older helper must not confirm resize or rollback: %v", err)
	}
	newer := &sizingHelperRunner{response: Response{State: protocol.RuntimeState{ID: original.ID, State: "stopped"}}}
	limits := protocol.DefaultNodeLimits()
	a = New(Config{Runner: newer, NodeLimits: &limits})
	if _, err := a.ResizeStopped(context.Background(), original, target, true); err != nil {
		t.Fatal(err)
	}
	if req := newer.request; req.Action != "resize" || !req.RecoveryOnly || req.Resize == nil || *req.Resize != target ||
		req.Limits == nil || *req.Limits != limits || !runtimeutil.SameMachine(req.Sandbox, original) {
		t.Fatalf("resize helper request changed original spec or policy: %+v", req)
	}
}
