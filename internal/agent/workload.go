package agent

import (
	"context"
	"errors"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

type installedCredential struct {
	generation   int64
	boot, serial string
}

func (a *agent) configureCredential(ctx context.Context, b protocol.Sandbox, boot string, d protocol.Desired, ssh guestAPI) (string, error) {
	if b.WorkloadIdentity == nil {
		return "", nil
	}
	if b.BootID != "" && b.Observed == "running" && b.BootID != boot {
		return "", errors.New("credential cannot be installed on an unexpected boot")
	}
	for _, c := range d.Credentials {
		if c.SandboxID != b.ID || c.Generation != b.Generation || !time.Now().Before(c.ExpiresAt) {
			continue
		}
		if a.credentials == nil {
			a.credentials = map[string]installedCredential{}
		}
		want := installedCredential{b.Generation, boot, c.Serial}
		if a.credentials[b.ID] != want {
			if _, err := ssh.Call(ctx, guest.Request{Action: "install-credential", BootID: boot, Credential: &c}); err != nil {
				return "", err
			}
			a.credentials[b.ID] = want
		}
		return c.Serial, nil
	}
	if a.credentials[b.ID].generation != b.Generation {
		if b.BootID != boot {
			return "", errors.New("workload credential is unavailable")
		}
		if _, err := ssh.Call(ctx, guest.Request{Action: "credential-status", BootID: boot}); err != nil {
			return "", err
		}
		if a.credentials == nil {
			a.credentials = map[string]installedCredential{}
		}
		a.credentials[b.ID] = installedCredential{generation: b.Generation, boot: boot}
	}
	return "", nil
}

func (a *agent) prepareCredential(ctx context.Context, b protocol.Sandbox, boot string, ssh guestAPI) error {
	if b.WorkloadIdentity == nil {
		return nil
	}
	d, fresh := a.snapshot()
	if !fresh {
		return errors.New("workload credential authorization unavailable")
	}
	for _, remote := range d.Sandboxes {
		if remote.ID == b.ID {
			_, err := a.configureCredential(ctx, remote, boot, d, ssh)
			return err
		}
	}
	return errors.New("workload sandbox authorization unavailable")
}

func (a *agent) workloadObservation(ctx context.Context, b protocol.Sandbox, state protocol.RuntimeState, d protocol.Desired) *protocol.WorkloadObservation {
	if !state.Ready || b.AccessRevoked || state.BootID == "" || (b.BootID != "" && b.BootID != state.BootID) {
		return nil
	}
	w := &protocol.WorkloadObservation{}
	if c := a.credentials[b.ID]; c.generation == b.Generation && c.boot == state.BootID {
		for _, pending := range d.Credentials {
			if pending.SandboxID == b.ID && pending.Serial == c.serial {
				w.CredentialSerial = c.serial
				break
			}
		}
	}
	var commands []protocol.ProcessCommand
	for _, c := range d.Processes {
		if c.SandboxID != b.ID || c.Generation != b.Generation || c.BootID != state.BootID ||
			len(commands) >= 64 || !a.currentProcess(c) {
			continue
		}
		if c.Spec != nil && a.usesEgressProxy(b) {
			spec := *c.Spec
			spec.Env = egressEnvironment(spec.Env)
			c.Spec = &spec
		}
		commands = append(commands, c)
	}
	if len(commands) > 0 && a.egressAllowed(b.ID, b.Generation) {
		ep, err := a.runtimes[b.Runtime].Endpoint(ctx, b.ID)
		if err == nil {
			reply, err := a.guest(ep).Call(ctx, guest.Request{Action: "managed-processes", Processes: commands, BootID: state.BootID})
			if err == nil {
				w.Processes = reply.ProcessUpdates
			}
		}
	}
	if d.SupportsListeningPorts {
		if rt := a.runtimes[b.Runtime]; rt != nil {
			portCtx, portCancel := context.WithTimeout(ctx, time.Second)
			ep, err := rt.Endpoint(portCtx, b.ID)
			if err == nil {
				if lister, ok := a.guest(ep).(interface {
					ListPorts(context.Context) ([]protocol.ListeningPort, error)
				}); ok {
					ports, err := lister.ListPorts(portCtx)
					if err == nil && len(ports) > 0 {
						sanitized := protocol.SanitizeListeningPorts(ports, b.NetworkPolicy)
						w.ListeningPorts = a.filterInternalPorts(b.ID, state.BootID, sanitized)
					}
				}
			}
			portCancel()
		}
	}
	if w.CredentialSerial == "" && len(w.Processes) == 0 && len(w.ListeningPorts) == 0 {
		return nil
	}
	return w
}

func (a *agent) currentProcess(command protocol.ProcessCommand) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, current := range a.desired.Processes {
		if current.ID == command.ID {
			return current.Revision == command.Revision && current.Generation == command.Generation && current.BootID == command.BootID
		}
	}
	return false
}
