package guest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/creack/pty"
)

const HelperPath = "/usr/local/bin/sbx-guest-helper"
const MaxOutput = 4 << 20

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type Request struct {
	Capsule        *protocol.CapsuleBinding     `json:"capsule,omitempty"`
	SSHKeys        *protocol.SSHProjection      `json:"ssh_keys,omitempty"`
	WarmClaim      *WarmClaim                   `json:"warm_claim,omitempty"`
	LowPortForward *LowPortForward              `json:"low_port_forward,omitempty"`
	BootID         string                       `json:"boot_id,omitempty"`
	Processes      []protocol.ProcessCommand    `json:"processes,omitempty"`
	Credential     *protocol.CredentialDelivery `json:"credential,omitempty"`
	Action         string                       `json:"action"`
	Exec           *protocol.ExecRequest        `json:"exec,omitempty"`
	Mount          *MountRequest                `json:"mount,omitempty"`
	Network        []EndpointMapping            `json:"network,omitempty"`
	StoragePlugin  string                       `json:"storage_plugin,omitempty"`
}
type LowPortForward struct {
	Port     int `json:"port"`
	Upstream int `json:"upstream"`
}

type MountRequest struct {
	ID            string                       `json:"id"`
	MetaURL       string                       `json:"meta_url,omitempty"`
	Target        string                       `json:"target"`
	ReadOnly      bool                         `json:"read_only"`
	Secrets       map[string]string            `json:"secrets,omitempty"`
	Network       []EndpointMapping            `json:"network,omitempty"`
	Profile       *protocol.StorageProfile     `json:"profile,omitempty"`
	PluginSecrets map[string]map[string]string `json:"plugin_secrets,omitempty"`
}
type Reply struct {
	ErrorCode string `json:"error_code,omitempty"`
	component.Build
	SSHState       *protocol.SSHProjection       `json:"ssh_state,omitempty"`
	HostKey        string                        `json:"host_key,omitempty"`
	SandboxID      string                        `json:"sandbox_id,omitempty"`
	ProcessUpdates []protocol.ProcessObservation `json:"process_updates,omitempty"`
	ListeningPorts []protocol.ListeningPort      `json:"listening_ports,omitempty"`
	Result         *protocol.ExecResult          `json:"result,omitempty"`
	BootID         string                        `json:"boot_id,omitempty"`
	Mounted        bool                          `json:"mounted,omitempty"`
	ReadOnly       bool                          `json:"read_only,omitempty"`
	Error          string                        `json:"error,omitempty"`
	ArtifactSHA256 string                        `json:"artifact_sha256,omitempty"`
}

func ServeHelper(ctx context.Context, in io.Reader, out io.Writer) error {
	return ServeVersionedHelper(ctx, in, out, "dev")
}

func ServeVersionedHelper(ctx context.Context, in io.Reader, out io.Writer, version string) error {
	raw, err := io.ReadAll(io.LimitReader(in, (8<<20)+1))
	defer clear(raw)
	if err != nil || len(raw) > 8<<20 {
		return errors.New("helper request too large or unreadable")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var req Request
	if err := d.Decode(&req); err != nil {
		return errors.New("invalid helper request")
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("extra helper input")
	}
	reply := Handle(ctx, req)
	if req.Action == "ready" && reply.Error == "" {
		reply.Build = component.RuntimeBuild(version, "ready", "exec", "list-ports", "ssh-serve")
	}
	return json.NewEncoder(out).Encode(reply)
}
func Handle(ctx context.Context, req Request) Reply {
	switch req.Action {
	case "ssh-keys-apply":
		return applySSHKeys(req)
	case "claim-warm-vm":
		return claimWarmVM(ctx, req)
	case "managed-processes", "install-credential", "credential-status", "configure-low-port-forward":
		return handleWorkload(ctx, req)
	case "juicefs-ready":
		return installedJuiceFS()
	case "storage-plugin-ready":
		return installedStoragePlugin(req.StoragePlugin)
	case "exec":
		if os.Geteuid() == 0 && os.Getenv("SUDO_UID") != "" {
			return Reply{Error: "sudo helper only permits storage management"}
		}
		if req.Exec == nil {
			return Reply{Error: "execution request missing"}
		}
		r := RunLocal(ctx, *req.Exec)
		return Reply{Result: &r}
	case "list-ports":
		if os.Geteuid() == 0 && os.Getenv("SUDO_UID") != "" {
			return Reply{Error: "sudo helper only permits storage management"}
		}
		return Reply{ListeningPorts: ListListeningPorts()}
	case "ready":
		if req.Capsule != nil && VerifyCapsule(*req.Capsule) != nil {
			return Reply{Error: "capsule verification failed"}
		}
		boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if err != nil {
			return Reply{Error: "Linux boot identity unavailable"}
		}
		if _, err = os.Stat("/dev/fuse"); err != nil {
			return Reply{ErrorCode: protocol.FuseUnavailable, Error: "FUSE device unavailable"}
		}
		return Reply{BootID: strings.TrimSpace(string(boot))}
	case "mount", "mount-health", "unmount":
		if req.Mount == nil {
			return Reply{ErrorCode: protocol.InvalidStorageProfile, Error: "mount request missing"}
		}
		reply := handleMount(ctx, req.Action, *req.Mount)
		if reply.Error != "" && !protocol.ValidStorageErrorCode(reply.ErrorCode) {
			reply.ErrorCode = map[string]string{"mount": protocol.StorageMountFailed, "mount-health": protocol.StorageMountUnavailable, "unmount": protocol.StorageUnmountFailed}[req.Action]
		}
		return reply
	case "serve-storage-network":
		if os.Geteuid() != 0 {
			return Reply{Error: "storage network requires guest root"}
		}
		if err := serveStorageNetwork(ctx, req.Network); err != nil {
			return Reply{Error: "storage network failed"}
		}
		return Reply{}
	default:
		return Reply{Error: "unsupported helper action"}
	}
}

// RunLocal executes exact argv. Shell interpretation only happens if the caller
// explicitly requests a shell in argv; JSON fields are never concatenated.
func RunLocal(parent context.Context, r protocol.ExecRequest) protocol.ExecResult {
	result := protocol.ExecResult{State: "failed", ExitCode: -1}
	if len(r.Argv) == 0 || r.Argv[0] == "" || len(r.Argv) > 1024 {
		result.Error = "invalid argv"
		return result
	}
	if len(r.Stdin) > 4<<20 || r.TimeoutSeconds < 0 || r.TimeoutSeconds > 3600 {
		result.Error = "invalid execution limits"
		return result
	}
	for _, a := range r.Argv {
		if strings.ContainsRune(a, 0) {
			result.Error = "invalid argv"
			return result
		}
	}
	timeout := time.Duration(r.TimeoutSeconds) * time.Second
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.Argv[0], r.Argv[1:]...)
	cmd.Dir = r.Cwd
	cmd.Env = os.Environ()
	for k, v := range r.Env {
		if !envName.MatchString(k) || strings.ContainsRune(v, 0) {
			result.Error = "invalid environment"
			return result
		}
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	stdout := &limitedBuffer{limit: MaxOutput}
	stderr := &limitedBuffer{limit: MaxOutput}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second
	var err error
	if r.PTY {
		err = runPTY(cmd, r.Stdin, stdout)
	} else {
		cmd.Stdin = bytes.NewReader(r.Stdin)
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		err = cmd.Run()
	}
	result.Stdout = stdout.Bytes()
	result.Stderr = stderr.Bytes()
	if ctx.Err() != nil {
		result.State = "timed_out"
		result.Error = "execution canceled or timed out"
		return result
	}
	if err == nil {
		result.State = "completed"
		result.ExitCode = 0
	} else {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			result.State = "completed"
			result.ExitCode = ee.ExitCode()
		} else {
			result.Error = fmt.Sprintf("execution failed: %v", err)
		}
	}
	if stdout.truncated || stderr.truncated {
		result.Error = "output truncated at 4 MiB per stream"
	}
	return result
}

// runPTY provides a real terminal, with stdout and stderr merged into stdout.
// This endpoint is a bounded transaction, not an interactive terminal protocol:
// it supplies the request's input followed by the terminal's canonical EOF.
// Programs that change to raw input mode must finish themselves or time out.
func runPTY(cmd *exec.Cmd, input []byte, output io.Writer) error {
	terminal, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 24, Cols: 80})
	if err != nil {
		return err
	}
	defer terminal.Close()
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		_, _ = io.Copy(output, terminal) // Linux ends a PTY with EIO, Darwin with EOF.
	}()
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		if _, err := terminal.Write(input); err == nil {
			// A first EOF flushes an unterminated line; the second produces EOF.
			_, _ = terminal.Write([]byte{4, 4})
		}
	}()
	err = cmd.Wait()
	select {
	case <-readDone:
	case <-time.After(2 * time.Second):
		// A descendant can retain the slave; close the master to bound collection.
		_ = terminal.Close()
		<-readDone
	}
	_ = terminal.Close()
	<-writeDone
	return err
}

type limitedBuffer struct {
	b         bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := b.limit - b.b.Len()
	if len(p) > remaining {
		b.truncated = true
		p = p[:remaining]
	}
	_, _ = b.b.Write(p)
	return n, nil
}
func (b *limitedBuffer) Bytes() []byte { return b.b.Bytes() }
