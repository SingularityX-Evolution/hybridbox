package control

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

const maxLiveProcesses = 64

type storedProcess struct {
	protocol.ProcessStatus
	Generation int64  `json:"generation"`
	BootID     string `json:"boot_id"`
	Revision   int64  `json:"revision"`
	Action     string `json:"action"`
	Envelope   []byte `json:"envelope,omitempty"`
}

func (s *Server) workloadSandbox(a actor, id string) (protocol.Sandbox, error) {
	b, err := get[protocol.Sandbox](s.store.db, "sandbox", id)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (!s.inProject(a, b.Project) || !canRead(a, b.Owner))) {
		return b, fail(404, "not_found", "sandbox not found")
	}
	return b, err
}

func workloadReady(b protocol.Sandbox) bool {
	return b.Desired == "running" && b.Observed == "running" && b.Readiness == "ready" && b.BootID != "" && !b.AccessRevoked
}

func isProcessTerminal(state string) bool {
	return state == "exited" || state == "failed" || state == "stopped"
}

func (s *Server) processRoute(w http.ResponseWriter, r *http.Request, a actor, path []string) error {
	b, err := s.workloadSandbox(a, path[0])
	if err != nil {
		return err
	}
	if len(path) == 2 && r.Method == http.MethodGet {
		all, err := list[storedProcess](s.store.db, "managed-process")
		if err != nil {
			return err
		}
		out := []protocol.ProcessStatus{}
		for _, p := range all {
			if p.SandboxID == b.ID {
				out = append(out, p.ProcessStatus)
			}
		}
		write(w, 200, out)
		return nil
	}
	if len(path) == 2 && r.Method == http.MethodPost {
		if !canWrite(a, b.Owner) {
			return fail(403, "forbidden", "write role required")
		}
		return s.createProcess(w, r, a, b)
	}
	if len(path) != 3 && (len(path) != 4 || path[3] != "actions" || r.Method != http.MethodPost) {
		return fail(404, "not_found", "process endpoint not found")
	}
	p, err := get[storedProcess](s.store.db, "managed-process", path[2])
	if errors.Is(err, sql.ErrNoRows) || (err == nil && p.SandboxID != b.ID) {
		return fail(404, "not_found", "process not found")
	}
	if err != nil {
		return err
	}
	if len(path) == 3 && r.Method == http.MethodGet {
		write(w, 200, p.ProcessStatus)
		return nil
	}
	if len(path) != 4 {
		return fail(404, "not_found", "process endpoint not found")
	}
	if !canWrite(a, b.Owner) {
		return fail(403, "forbidden", "write role required")
	}
	return s.actionProcess(w, r, a, b, p)
}

func (s *Server) processIdempotency(a actor, r *http.Request, scope string, payload any) (key, digest, id string, err error) {
	key, err = idempotencyKey(r)
	if err != nil {
		return
	}
	var b []byte
	b, err = json.Marshal(payload)
	if err != nil {
		return
	}
	mac := hmac.New(sha256.New, s.workload.digestKey)
	_, _ = mac.Write(b)
	digest = hex.EncodeToString(mac.Sum(nil))
	id, err = idempotencyResult(s.store.db, a, scope, key, digest)
	return
}

func (s *Server) saveProcess(a actor, scope, key, digest string, p storedProcess) error {
	return s.tx(func(tx *storeTx) error {
		if err := put(tx, "managed-process", p.ID, p); err != nil {
			return err
		}
		if err := saveIdempotency(tx, a, scope, key, digest, p.ID); err != nil {
			return err
		}
		return s.audit(tx, a.subject, "process."+p.Action, p.ID)
	})
}

func processResponse(w http.ResponseWriter, p protocol.ProcessStatus) error {
	w.Header().Set("Location", "/v1/sandboxes/"+p.SandboxID+"/processes/"+p.ID)
	write(w, http.StatusAccepted, p)
	return nil
}

func (s *Server) createProcess(w http.ResponseWriter, r *http.Request, a actor, b protocol.Sandbox) error {
	var req protocol.ProcessRequest
	if err := read(r, &req); err != nil {
		return err
	}
	scope := "processes/" + b.ID
	key, digest, id, err := s.processIdempotency(a, r, scope, req)
	if err != nil {
		return err
	}
	if id != "" {
		p, err := get[storedProcess](s.store.db, "managed-process", id)
		if err != nil {
			return err
		}
		return processResponse(w, p.ProcessStatus)
	}
	if err := req.Validate(); err != nil {
		return fail(400, "invalid_request", err.Error())
	}
	if !workloadReady(b) {
		return fail(409, "sandbox_not_ready", "sandbox must be running and ready")
	}
	listed, err := list[storedProcess](s.store.db, "managed-process")
	if err != nil {
		return err
	}
	live := 0
	for _, p := range listed {
		if p.SandboxID == b.ID && p.Generation == b.Generation && !isProcessTerminal(p.State) {
			live++
			if p.Name == req.Name {
				return fail(409, "name_conflict", "managed process name already in use")
			}
		}
	}
	if live >= maxLiveProcesses {
		return fail(409, "process_capacity", "sandbox managed process limit reached")
	}
	id = protocol.NewID("proc")
	envelope, err := s.workload.seal("process", id, req)
	if err != nil {
		return err
	}
	p := storedProcess{ProcessStatus: protocol.ProcessStatus{ID: id, SandboxID: b.ID, Name: req.Name, Desired: "running", State: "starting"},
		Generation: b.Generation, BootID: b.BootID, Revision: 1, Action: "start", Envelope: envelope}
	if err := s.saveProcess(a, scope, key, digest, p); err != nil {
		return err
	}
	return processResponse(w, p.ProcessStatus)
}

func (s *Server) actionProcess(w http.ResponseWriter, r *http.Request, a actor, b protocol.Sandbox, p storedProcess) error {
	var req protocol.ProcessActionRequest
	if err := read(r, &req); err != nil {
		return err
	}
	scope := "process-action/" + p.ID
	key, digest, id, err := s.processIdempotency(a, r, scope, req)
	if err != nil {
		return err
	}
	if id != "" {
		return processResponse(w, p.ProcessStatus)
	}
	if req.Action != "stop" && req.Action != "kill" {
		return fail(400, "invalid_action", "action must be stop or kill")
	}
	if p.Generation != b.Generation || p.BootID != b.BootID || !workloadReady(b) {
		return fail(409, "sandbox_not_ready", "sandbox must be running and ready on the original boot")
	}
	p.Revision++
	p.Desired, p.Action, p.Envelope = "stopped", req.Action, nil
	if isProcessTerminal(p.State) {
		p.Action = "observe"
	}
	if err := s.saveProcess(a, scope, key, digest, p); err != nil {
		return err
	}
	return processResponse(w, p.ProcessStatus)
}

func (s *Server) updateSandboxProcesses(q querier, sandboxID, state, reason string) error {
	listed, err := list[storedProcess](q, "managed-process")
	if err != nil {
		return err
	}
	for _, p := range listed {
		if p.SandboxID != sandboxID || (p.Desired == "stopped" && isProcessTerminal(p.State)) {
			continue
		}
		p.Desired, p.Action, p.Envelope = "stopped", "observe", nil
		p.Revision++
		if state != "" && !isProcessTerminal(p.State) {
			p.State, p.Reason, p.PID = state, reason, 0
			if state == "stopped" {
				now := s.now()
				p.FinishedAt = &now
			}
		}
		if err := put(q, "managed-process", p.ID, p); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) addWorkloadCommands(out *protocol.Desired, byID map[string]protocol.Sandbox, objects []storedObject) error {
	processes, err := decodeKind[storedProcess](objects, "managed-process")
	if err != nil {
		return err
	}
	startBytes := 0
	for _, p := range processes {
		b := byID[p.SandboxID]
		if !workloadReady(b) || p.Generation != b.Generation || p.BootID != b.BootID || isProcessTerminal(p.State) {
			continue
		}
		command := protocol.ProcessCommand{ID: p.ID, SandboxID: p.SandboxID, Generation: p.Generation, BootID: p.BootID,
			Revision: p.Revision, Action: p.Action}
		if p.Action == "start" {
			// Bound sensitive payloads on the existing node polling endpoint.
			if startBytes+len(p.Envelope) > 1<<20 {
				continue
			}
			var spec protocol.ProcessRequest
			if err := s.workload.open("process", p.ID, p.Envelope, &spec); err != nil {
				return err
			}
			command.Spec = &spec
			startBytes += len(p.Envelope)
		}
		out.Processes = append(out.Processes, command)
	}
	credentials, err := decodeKind[storedCredential](objects, "workload-credential")
	if err != nil {
		return err
	}
	for _, c := range credentials {
		b := byID[c.SandboxID]
		if b.Desired != "running" || b.AccessRevoked || c.Generation != b.Generation || c.RevokedAt != nil || !s.now().Before(c.ExpiresAt) {
			continue
		}
		delivery := protocol.CredentialDelivery{SandboxID: c.SandboxID, Generation: c.Generation, WorkloadCredential: c.WorkloadCredential}
		if len(c.Envelope) > 0 {
			if err := s.workload.open("credential", c.Serial, c.Envelope, &delivery.Files); err != nil {
				return err
			}
		} else {
			// An acknowledged credential has no remaining key material.
			continue
		}
		out.Credentials = append(out.Credentials, delivery)
	}
	return nil
}

func (s *Server) applyWorkloadObservation(tx *storeTx, b protocol.Sandbox, obs protocol.Observation) error {
	w := obs.Workload
	if w == nil {
		return nil
	}
	if len(w.Processes) > maxLiveProcesses {
		return fail(400, "invalid_request", "too many process observations")
	}
	if !workloadReady(b) || !obs.Runtime.Ready || b.BootID != obs.Runtime.BootID {
		return nil
	}
	for _, update := range w.Processes {
		p, err := get[storedProcess](tx, "managed-process", update.ID)
		if err != nil || p.SandboxID != b.ID {
			return fail(403, "forbidden", "process observation does not belong to sandbox")
		}
		if p.Revision != update.Revision || p.Generation != b.Generation || p.BootID != b.BootID {
			continue
		}
		v := update.Status
		switch v.State {
		case "starting", "running", "exited", "failed", "stopped", "unknown":
		default:
			return fail(400, "invalid_request", "invalid observed process state")
		}
		if v.PID < 0 || len(v.Signal) > 32 || len(v.Reason) > 128 {
			return fail(400, "invalid_request", "invalid observed process summary")
		}
		v.ID, v.SandboxID, v.Name, v.Desired = p.ID, p.SandboxID, p.Name, p.Desired
		v.OOMKilled = v.OOMKilled || p.OOMKilled
		p.ProcessStatus = v
		if update.Acknowledged || (v.State != "unknown" && v.State != "starting") {
			if p.Desired == "running" || isProcessTerminal(v.State) {
				p.Action, p.Envelope = "observe", nil
			}
		}
		if err := put(tx, "managed-process", p.ID, p); err != nil {
			return err
		}
	}
	if w.CredentialSerial == "" {
		return nil
	}
	value, err := get[storedCredential](tx, "workload-credential", w.CredentialSerial)
	if err != nil || value.SandboxID != b.ID {
		return fail(403, "forbidden", "credential observation does not belong to sandbox")
	}
	if value.RevokedAt != nil || value.Generation != b.Generation || len(value.Envelope) == 0 || !s.now().Before(value.ExpiresAt) {
		return nil
	}
	if err := s.revokeWorkload(tx, b.ID, value.Serial); err != nil {
		return err
	}
	value.Envelope = nil
	return put(tx, "workload-credential", value.Serial, value)
}
