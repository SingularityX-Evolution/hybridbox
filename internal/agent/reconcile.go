package agent

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/guest"
	"github.com/SingularityX-Evolution/hybridbox/internal/hoststorage"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/runtimeutil"
	"github.com/SingularityX-Evolution/hybridbox/internal/storage"
)

func (a *agent) reconcile(parent context.Context) error {
	if !a.beginReconcile() {
		return nil
	}
	defer a.endReconcile()
	d, fresh := a.snapshot()
	if !fresh {
		_ = a.cleanupStorage(parent, "ControlPolicyStale")
		if a.links != nil {
			a.links.Sync(parent, nil)
		}
		return nil
	}
	for _, c := range d.Commands {
		if !a.current(c) {
			continue
		}
		if err := a.command(parent, c); err != nil {
			return err
		}
	}
	d, fresh = a.snapshot()
	if !fresh {
		_ = a.cleanupStorage(parent, "ControlPolicyStaleAfterCommand")
		if a.links != nil {
			a.links.Sync(parent, nil)
		}
		return nil
	}
	for _, b := range d.Sandboxes {
		if b.WorkDiskPolicy == protocol.Ephemeral && b.LeasePhase != protocol.LeaseActive {
			if b.LeasePhase == protocol.LeaseTearingDown {
				a.reclaimLease(parent, b)
			}
			continue
		}
		ctx, cancel := context.WithTimeout(parent, 30*time.Second)
		state := protocol.RuntimeState{ID: b.ID, State: "unknown"}
		local, recipeErr := approvedSandbox(a.cfg, a.recipes, b)
		var err error
		rt := a.runtimes[b.Runtime]
		if rt == nil {
			err = errors.New("unsupported runtime")
		} else {
			// Inspect takes only an owned ID; catalog removal must not make a
			// known stopped VM become an unknown VM in the directory.
			state, err = rt.Inspect(ctx, b.ID)
		}
		if err != nil {
			state = protocol.RuntimeState{ID: b.ID, State: "unknown", Reason: "RuntimeInspectionUnavailable"}
			if a.ownsHostStorage(ctx, b) {
				state, err = a.stopHostStorage(ctx, b, "RuntimeInspectionUnavailable")
				state.Ready = false
				state.Reason = "HostStorageInspectionUnavailable"
			}
		}
		if b.AccessRevoked {
			state.Ready = false
			state.Reason = "AccessRevoked"
			if e := a.suspendStorage(ctx, b, state); e != nil {
				state.Reason = "StorageCleanupIncomplete"
			}
			if rt != nil && a.ownsHostStorage(ctx, b) {
				state, err = rt.Inspect(ctx, b.ID)
				state.Ready = false
				if err != nil {
					state.Reason = "HostStorageCleanupIncomplete"
				} else {
					state.Reason = "AccessRevoked"
				}
			}
		} else if state.State == "running" && b.Desired == "running" {
			if recipeErr != nil {
				state.Ready = false
				state.Reason = "NodeRecipeRejected"
				a.closeForwards(b.ID)
				if a.ownsHostStorage(ctx, b) {
					state, err = a.stopHostStorage(ctx, b, "NodeRecipeRejected")
					state.Ready = false
					state.Reason = "NodeRecipeRejected"
				}
			} else if b.FromSnapshotID != "" && a.journal.Sandboxes[b.ID].RestoredFrom != b.FromSnapshotID {
				state.Ready = false
				state.Reason = "SnapshotRestoreIncomplete"
			} else if saved, ok := a.journal.Sandboxes[b.ID]; ok && err == nil {
				// The node journal, not a remote host path, supplies approved storage recipes.
				state, err = a.ready(ctx, local, state, saved.Profiles)
				if err != nil {
					state.Ready = false
					state.Reason = protocol.StorageErrorCode(err, "GuestOrStorageUnavailable")
				}
			} else {
				state.Ready = false
				state.Reason = "NodeJournalUnavailable"
				if a.ownsHostStorage(ctx, b) {
					state, err = a.stopHostStorage(ctx, b, "NodeJournalUnavailable")
					state.Reason = "NodeJournalUnavailable"
				}
			}
		} else {
			state.Ready = false
			if state.State != "running" {
				a.closeForwards(b.ID)
			}
		}
		workload := a.workloadObservation(ctx, b, state, d)
		cancel()
		a.observeWorkload(b, state, workload)
	}
	if a.links != nil {
		var source []protocol.Link
		for _, l := range d.Links {
			if l.Revoked {
				continue
			}
			if _, _, err := a.lookup(parent, l.SourceSandboxID, ""); err == nil {
				source = append(source, l)
			}
		}
		a.links.Sync(parent, source)
	}
	return nil
}
func (a *agent) command(parent context.Context, c protocol.Command) error {
	op := c.Operation
	b := c.Sandbox
	if !protocol.ValidID(op.ID) || op.NodeID != a.cfg.Client.NodeID || op.Project != a.cfg.Client.Project || op.SandboxID != b.ID || op.ExpectedRevision != b.Revision {
		return errors.New("invalid control operation identity")
	}
	if !a.current(c) {
		return nil
	}
	if b.LeaseEvidence() && (!b.HasWorkDiskLease() || len(c.StorageProfiles) != 0) {
		return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "failed", Error: "LeaseStorageConflict"})
	}
	if op.Action == "resize" {
		return a.resizeStopped(parent, c)
	}
	if old, ok := a.journal.Operations[op.ID]; ok {
		if old.Command.Operation.ExpectedRevision != op.ExpectedRevision || old.Command.Operation.Action != op.Action ||
			old.Command.Sandbox.ID != b.ID || old.Command.Sandbox.VolumeID != b.VolumeID || old.Command.Sandbox.VolumeDurability.Normalized() != b.VolumeDurability.Normalized() ||
			old.Command.Sandbox.WorkDiskPolicy != b.WorkDiskPolicy || old.Command.Sandbox.LeaseID != b.LeaseID ||
			old.Command.Sandbox.Generation != b.Generation || old.Command.Sandbox.FromSnapshotID != b.FromSnapshotID || snapshotID(old.Command) != snapshotID(c) {
			return errors.New("operation ID changed immutable command")
		}
		if old.Result != nil && (old.Result.State == "succeeded" || old.Result.State == "failed") {
			a.queue(*old.Result)
			return nil
		}
		// A progress report can retire the reservation before the terminal
		// result reaches control. Only an unsettled intent needs authorization.
		if !writerCompatible(op.Action, old.Command.Sandbox.VolumeWriterEpoch, b.VolumeWriterEpoch) {
			return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "failed", Error: "AuthorizationChanged"})
		}
	}
	if b.AccessRevoked && (op.Action == "create" || op.Action == "start" || op.Action == "snapshot-create") {
		return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "failed", Error: "AccessRevoked", Runtime: protocol.RuntimeState{ID: b.ID, State: "unknown", Reason: "AccessRevoked"}})
	}
	if reason := snapshotRejection(c); reason != "" {
		return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "failed", Error: reason})
	}
	saved := a.journal.Sandboxes[b.ID]
	if b.FromSnapshotID != "" && saved.RestoredFrom != b.FromSnapshotID && (op.Action == "start" || op.Action == "snapshot-create") {
		return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "failed", Error: "SnapshotRestoreIncomplete"})
	}
	local, err := approvedSandbox(a.cfg, a.recipes, b)
	// Revoking an environment recipe must not prevent cleanup of a VM already
	// recorded as ours. Cleanup uses the journal's original paths and mounts.
	if err != nil && (op.Action == "stop" || op.Action == "force-stop" || op.Action == "delete-compute") {
		if saved, ok := a.journal.Sandboxes[b.ID]; ok {
			old := saved.Sandbox
			if b.NodeID == a.cfg.Client.NodeID && b.Project == a.cfg.Client.Project &&
				runtimeutil.SameMachine(old, cleanupIdentity(b, old.Environment)) {
				local = old
				local.Revision, local.Generation, local.Desired = b.Revision, b.Generation, b.Desired
				local.AccessRevoked = b.AccessRevoked
				err = nil
			}
		}
	}
	if err != nil {
		return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "failed", Error: "NodeRecipeOrOwnershipRejected", Runtime: protocol.RuntimeState{ID: b.ID, State: "unknown", Reason: "NodeRecipeOrOwnershipRejected"}})
	}
	rt := a.runtimes[b.Runtime]
	if rt == nil {
		return errors.New("runtime implementation unavailable")
	}
	if op.Action == "create" || op.Action == "start" {
		if e := hoststorage.ValidateSandbox(a.cfg.HostStorageFile, local, c.StorageProfiles); e != nil {
			state := protocol.RuntimeState{ID: b.ID, State: "unknown", Reason: "HostStoragePolicyRejected"}
			if a.ownsHostStorage(parent, b) {
				state, _ = a.stopHostStorage(parent, b, "CommandHostStoragePolicyRejected")
				state.Reason = "HostStoragePolicyRejected"
			}
			return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "failed", Error: "HostStoragePolicyRejected", Runtime: state})
		}
		// Fail before creating a VM if its requested guest plugin is absent.
		// Host shares follow their own approval and cleanup path above.
		if len(local.Mounts) > 0 && !hostProfiles(c.StorageProfiles) {
			if _, err := a.storageByName.resolve(local.Mounts, c.StorageProfiles); err != nil {
				state := protocol.RuntimeState{ID: b.ID, State: "unknown", Reason: protocol.StorageErrorCode(err, "StoragePluginUnavailable")}
				return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "failed", Error: err.Error(), Runtime: state})
			}
		}
	}
	// Preserve the original mount recipes across cleanup retries. A legacy
	// journal with no profile snapshot can still use the command metadata.
	if op.Action == "stop" || op.Action == "force-stop" || op.Action == "delete-compute" {
		if saved.Sandbox.ID == b.ID {
			local.Mounts = saved.Sandbox.Mounts
			if len(saved.Profiles) > 0 {
				c.StorageProfiles = saved.Profiles
			}
		}
	}
	if op.Action != "snapshot-create" {
		a.journal.Sandboxes[b.ID] = savedSandbox{Sandbox: local, RestoredFrom: saved.RestoredFrom, Profiles: append([]protocol.StorageProfile(nil), c.StorageProfiles...)}
	}
	a.journal.Operations[op.ID] = savedOperation{Command: journalCommand(c)}
	// Durable intent precedes every VM-side mutation. A replay always inspects
	// the same VM ID first, including when a previous command outcome was lost.
	if err = a.journal.save(a.journalDir); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, a.cfg.CommandTimeout)
	a.mu.Lock()
	a.activeID = op.ID
	a.activeCancel = cancel
	a.mu.Unlock()
	defer func() { cancel(); a.mu.Lock(); a.activeID = ""; a.activeCancel = nil; a.mu.Unlock() }()
	if op.Action == "create" && !b.Resources.Sizing().IsDefault() && !rt.Probe(ctx).ResourceSizing {
		return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "unknown", Error: "NodeResourceSizingUnavailable",
			Runtime: protocol.RuntimeState{ID: b.ID, State: "unknown", Reason: "NodeResourceSizingUnavailable"}})
	}
	state, inspectErr := rt.Inspect(ctx, b.ID)
	if inspectErr != nil {
		if a.ownsHostStorage(parent, b) {
			state, _ = a.stopHostStorage(parent, b, "CommandRuntimeInspectionUnavailable")
			state.Ready = false
			state.Reason = "HostStorageInspectionUnavailable"
			return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "unknown", Error: "RuntimeInspectionUnavailable", Runtime: state})
		}
		return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "unknown", Error: "RuntimeInspectionUnavailable", Runtime: protocol.RuntimeState{ID: b.ID, State: "unknown", Reason: "RuntimeInspectionUnavailable"}})
	}
	state.ID = b.ID
	progress := state
	progress.Ready = false
	progress.Reason = "LifecycleInProgress"
	a.queue(protocol.OperationResult{OperationID: op.ID, State: "running", Runtime: progress})
	if !a.current(c) {
		return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "unknown", Error: "AuthorizationChanged", Runtime: state})
	}
	localCommand := c
	localCommand.Sandbox = local
	switch op.Action {
	case "snapshot-create":
		return a.exportSnapshot(ctx, rt, localCommand, state)
	case "create", "start":
		if b.VolumeID != "" {
			ctx = a.withVolume(ctx, c)
		}
		switch state.State {
		case "running": // No duplicate create after a lost response or agent restart.
			if !state.Ready {
				state, err = rt.Start(ctx, local)
			}
		case "stopped":
			state, err = rt.Start(ctx, local)
		case "absent":
			if b.FromSnapshotID != "" && saved.RestoredFrom == b.FromSnapshotID {
				err = errors.New("restored workspace is missing")
			} else if op.Action == "create" {
				var claimed bool
				if !c.BypassWarmPool && local.WorkDiskPolicy == "" && !local.Toolchains && local.VolumeID == "" && !local.HasLocality() {
					state, claimed, err = warmPoolClaim(ctx, rt, local)
				}
				if err == nil && !claimed {
					state, err = rt.Create(ctx, local)
				}
			} else {
				err = errors.New("start requires existing compute")
			}
		default:
			err = errors.New("runtime state requires reconciliation")
		}
		if err == nil && op.Action == "create" && b.FromSnapshotID != "" {
			if state.State != "running" || !state.Ready || state.ID != b.ID || !a.current(c) {
				err = errors.New("snapshot target unavailable")
			} else {
				err = a.restoreWorkspace(ctx, rt, localCommand)
			}
		}
		if err == nil {
			state, err = a.ready(ctx, local, state, c.StorageProfiles)
			if err == nil && local.VolumeID != "" {
				// The worker may have exited during the final guest checks.
				_, err = rt.Endpoint(ctx, local.ID)
			}
		}
	case "stop", "force-stop", "delete-compute":
		if a.links != nil {
			a.links.Sync(ctx, nil)
		}
		// Deletion verifies an already stopped remote drive under the host
		// lock. Requiring another successful seal would strand a crashed VM.
		confirmStop := local.VolumeID != "" && state.State == "stopped" && op.Action != "delete-compute"
		if state.Reason == "AllocationPending" || confirmStop || (state.State != "stopped" && state.State != "absent" && state.State != "deleted") {
			if state.State == "running" && len(local.Mounts) > 0 && !a.ownsHostStorage(ctx, local) {
				if ep, e := rt.Endpoint(ctx, b.ID); e == nil {
					err = (storage.Manager{SecretDir: a.cfg.SecretDir}).UnmountProfiles(ctx, a.guest(ep), local, a.journal.Sandboxes[b.ID].Profiles)
				} else {
					err = e
				}
			}
			if err == nil || op.Action == "force-stop" {
				a.closeForwards(b.ID)
				state, err = rt.Stop(ctx, b.ID, op.Action == "force-stop")
			}
		} else {
			a.closeForwards(b.ID)
		}
		if err == nil && op.Action == "delete-compute" {
			err = rt.DeleteCompute(ctx, b.ID)
			if err == nil {
				state, err = rt.Inspect(ctx, b.ID)
				if err == nil && state.State == "absent" {
					state.State = "deleted"
				}
			}
		}
	default:
		err = errors.New("unsupported lifecycle operation")
	}
	state.ID = b.ID
	if err != nil {
		if a.ownsHostStorage(parent, b) {
			state, _ = a.stopHostStorage(parent, b, "LifecycleOrReadinessFailed")
		}
		// Inspect separately after a timeout; never assume the VM was not created.
		checkCtx, done := context.WithTimeout(parent, 15*time.Second)
		actual, e := rt.Inspect(checkCtx, b.ID)
		done()
		if e == nil {
			state = actual
			state.ID = b.ID
		}
		state.Ready = false
		resultState := "failed"
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || e != nil || state.State == "unknown" || state.State == "starting" || state.State == "provisioning" {
			resultState = "unknown"
		}
		state.Reason = protocol.StorageErrorCode(err, "LifecycleOrReadinessFailed")
		return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: resultState, Error: state.Reason, Runtime: state})
	}
	success := ((op.Action == "create" || op.Action == "start") && state.State == "running" && state.Ready && state.BootID != "") || ((op.Action == "stop" || op.Action == "force-stop") && state.State == "stopped") || (op.Action == "delete-compute" && state.State == "deleted")
	if !success {
		state.Ready = false
		return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "unknown", Error: "DesiredStateNotObserved", Runtime: state})
	}
	if op.Action != "create" && op.Action != "start" {
		state.Ready = false
	}
	r := protocol.OperationResult{OperationID: op.ID, State: "succeeded", Runtime: state}
	if op.Action == "create" && b.FromSnapshotID != "" {
		r.Snapshot = &protocol.SnapshotOperationResult{SnapshotID: b.FromSnapshotID}
	}
	return a.finish(c, r)
}

func (a *agent) resizeStopped(parent context.Context, c protocol.Command) error {
	op, b := c.Operation, c.Sandbox
	if op.Resize == nil || b.Desired != "stopped" || (b.AccessRevoked && !c.ResizeRecoveryOnly) {
		return errors.New("invalid stopped resize command")
	}
	if old, ok := a.journal.Operations[op.ID]; ok {
		prior := old.Command
		if prior.Operation.Action != op.Action || prior.Operation.ExpectedRevision != op.ExpectedRevision ||
			prior.Operation.Resize == nil || *prior.Operation.Resize != *op.Resize ||
			prior.Sandbox.Generation != b.Generation || !runtimeutil.SameMachine(prior.Sandbox, b) {
			return errors.New("operation ID changed immutable resize command")
		}
		if old.Result != nil && (old.Result.State == "succeeded" || old.Result.State == "failed") {
			a.queue(*old.Result)
			return nil
		}
	}
	// A VM may already exceed a newly lowered cap. Verify the original
	// recipe and identity here; the runtime checks the requested sizing.
	cfg := a.cfg
	cfg.Limits, cfg.VMLimits = nil, protocol.VMLimits{}
	original, err := approvedSandbox(cfg, a.recipes, b)
	if err != nil {
		// A previous dispatch may already have written the runtime record.
		// Keep the operation unresolved until the approved recipe is restored.
		return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "unknown",
			Error: "NodeRecipeOrOwnershipRejected", Runtime: protocol.RuntimeState{ID: b.ID, State: "unknown"}})
	}
	rt, ok := a.runtimes[b.Runtime].(protocol.StoppedResizer)
	if !ok {
		return a.finish(c, protocol.OperationResult{OperationID: op.ID, State: "unknown",
			Error: "NodeResourceSizingUnavailable", Runtime: protocol.RuntimeState{ID: b.ID, State: "unknown"}})
	}
	a.journal.Operations[op.ID] = savedOperation{Command: journalCommand(c)}
	if err := a.journal.save(a.journalDir); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, a.cfg.CommandTimeout)
	a.mu.Lock()
	a.activeID, a.activeCancel, a.activeResizeRecoveryOnly = op.ID, cancel, c.ResizeRecoveryOnly
	a.mu.Unlock()
	defer func() {
		cancel()
		a.mu.Lock()
		a.activeID, a.activeCancel, a.activeResizeRecoveryOnly = "", nil, false
		a.mu.Unlock()
	}()
	if !a.current(c) {
		return nil
	}
	state, err := rt.ResizeStopped(ctx, original, *op.Resize, c.ResizeRecoveryOnly)
	if state.State != "stopped" && state.State != "running" && state.State != "absent" && state.State != "deleted" {
		state.State = "unknown"
	}
	state.ID, state.Ready = b.ID, false
	result := protocol.OperationResult{OperationID: op.ID, State: "succeeded", Runtime: state}
	switch {
	case err == nil && state.State == "stopped":
		result.Resized = *op.Resize
		if saved, ok := a.journal.Sandboxes[b.ID]; ok {
			saved.Sandbox.Resources = op.Resize.Apply(saved.Sandbox.Resources)
			a.journal.Sandboxes[b.ID] = saved
		}
	case errors.Is(err, protocol.ErrResizeRejected):
		result.State, result.Error = "failed", err.Error()
	default:
		result.State, result.Error = "unknown", "NodeResizeOutcomeUncertain"
	}
	return a.finish(c, result)
}

func (a *agent) finish(c protocol.Command, r protocol.OperationResult) error {
	if r.Runtime.ID == "" {
		r.Runtime.ID = c.Sandbox.ID
	}
	if r.Runtime.State == "" {
		r.Runtime.State = "unknown"
	}
	a.journal.Operations[c.Operation.ID] = savedOperation{Command: journalCommand(c), Result: &r}
	if err := a.journal.save(a.journalDir); err != nil {
		return err
	}
	if c.Operation.Action == "resize" && r.State == "succeeded" {
		if err := runtimeutil.SyncDir(a.journalDir); err != nil {
			return err
		}
	}
	if c.Operation.Action == "snapshot-create" {
		a.queue(r)
		return nil
	}
	a.mu.Lock()
	a.pending[r.OperationID] = r
	a.local[c.Sandbox.ID] = observed{Revision: c.Sandbox.Revision, Generation: c.Sandbox.Generation, State: r.Runtime}
	a.observations[c.Sandbox.ID] = protocol.Observation{SandboxID: c.Sandbox.ID, Revision: c.Sandbox.Revision, Generation: c.Sandbox.Generation, Runtime: r.Runtime}
	a.mu.Unlock()
	return nil
}
func (a *agent) queue(r protocol.OperationResult) {
	a.mu.Lock()
	a.pending[r.OperationID] = r
	a.mu.Unlock()
}
func (a *agent) observe(b protocol.Sandbox, r protocol.RuntimeState) {
	a.observeWorkload(b, r, nil)
}

func (a *agent) observeWorkload(b protocol.Sandbox, r protocol.RuntimeState, workload *protocol.WorkloadObservation) {
	a.mu.Lock()
	a.local[b.ID] = observed{Revision: b.Revision, Generation: b.Generation, State: r}
	a.observations[b.ID] = protocol.Observation{SandboxID: b.ID, Revision: b.Revision, Generation: b.Generation, Runtime: r, Workload: workload}
	a.mu.Unlock()
}
func (a *agent) ready(ctx context.Context, b protocol.Sandbox, state protocol.RuntimeState, profiles []protocol.StorageProfile) (protocol.RuntimeState, error) {
	if rt, ok := a.runtimes[b.Runtime].(interface{ CheckLocality(protocol.Sandbox) error }); ok {
		if err := rt.CheckLocality(b); err != nil {
			a.closeForwards(b.ID)
			state.Ready = false
			return state, err
		}
	}
	if b.LeaseEvidence() && (!b.HasWorkDiskLease() || len(profiles) != 0 || a.ownsHostStorage(ctx, b)) {
		state.Ready = false
		return state, errors.New("leased sandbox storage conflict")
	}
	if hostProfiles(profiles) || a.ownsHostStorage(ctx, b) {
		return a.readyHostStorage(ctx, b, state, profiles)
	}
	runtimeReady := state.Ready
	state.Ready = false
	if b.AccessRevoked {
		return state, errors.New("sandbox access is revoked")
	}
	if state.State != "running" {
		return state, errors.New("guest is not running")
	}
	// Guest health cannot override the runtime's host identity, workspace or
	// installed-helper checks. Drop existing data forwards on this boundary.
	if !runtimeReady {
		a.closeForwards(b.ID)
		return state, errors.New("runtime readiness checks failed")
	}
	ep, err := a.runtimes[b.Runtime].Endpoint(ctx, b.ID)
	if err != nil {
		return state, err
	}
	ssh := a.guest(ep)
	boot, err := readyWithCapsule(ctx, ssh, &state, b.Capsule)
	if err != nil {
		if b.HasLocality() {
			a.closeForwards(b.ID)
		}
		if len(b.Mounts) > 0 && strings.Contains(err.Error(), "FUSE device unavailable") {
			return state, storagePluginError(protocol.FuseUnavailable, "guest FUSE device is unavailable")
		}
		return state, err
	}
	if state.BootID != "" && state.BootID != boot {
		return state, errors.New("guest boot identity changed during inspection")
	}
	state.BootID = boot
	a.invalidateStaleLocalBoot(b.ID, boot)
	if err := a.prepareCredential(ctx, b, boot, ssh); err != nil {
		return state, err
	}
	for key, forward := range a.forwards {
		if strings.HasPrefix(key, b.ID+"/") {
			select {
			case <-forward.Done():
				a.closeForwards(b.ID)
			default:
			}
		}
	}
	manager := storage.Manager{SecretDir: a.cfg.SecretDir, ManagedCredentials: a.storageCredentials, PrepareNetwork: func(ctx context.Context, s protocol.Sandbox, p protocol.StorageProfile) ([]guest.EndpointMapping, error) {
		approved := a.endpoints[p.ID]
		if len(approved) == 0 {
			return nil, nil
		}
		key := s.ID + "/" + p.ID
		if f := a.forwards[key]; f != nil && a.forwardBoot[key] == boot {
			return f.Mappings, nil
		}
		a.beginBridgeRebuild(s.ID, boot)
		if f := a.forwards[key]; f != nil {
			f.Close()
			delete(a.forwards, key)
			delete(a.forwardBoot, key)
		}
		// The forward context deliberately outlives this bounded mount call. It is
		// owned by the agent and closed on state change, lost policy or shutdown.
		f, e := storage.StartForwardSet(a.lifetime(), storage.ForwardConfig{ID: p.ID, StateDir: filepath.Join(a.cfg.RuntimeStateDir, "storage"), Guest: ep, Endpoints: approved})
		if e != nil {
			a.endBridgeRebuildStorage(s.ID, key, boot, nil, false)
			return nil, e
		}
		a.forwards[key] = f
		a.forwardBoot[key] = boot
		a.endBridgeRebuildStorage(s.ID, key, boot, f.Mappings, true)
		return f.Mappings, nil
	}}
	if len(b.Mounts) > 0 {
		if a.prepared[b.ID] != boot {
			drivers, err := a.storageByName.resolve(b.Mounts, profiles)
			if err != nil {
				return state, err
			}
			manager.Unavailable, err = installStorage(ctx, ep, b.Environment.Arch, drivers)
			if err != nil {
				return state, err
			}
			results, e := manager.MountAll(ctx, ssh, b, profiles)
			saved := a.journal.Sandboxes[b.ID]
			saved.MountResults = results
			a.journal.Sandboxes[b.ID] = saved
			if e != nil {
				a.closeForwards(b.ID)
				return state, e
			}
			// An optional failure must not leave an unused forwarding set.
			active := map[string]bool{}
			for _, r := range results {
				if r.Mounted {
					active[r.Dataset] = true
				}
			}
			for _, r := range results {
				key := b.ID + "/" + r.Dataset
				if f := a.forwards[key]; f != nil && !active[r.Dataset] {
					a.beginBridgeRebuild(b.ID, boot)
					f.Close()
					delete(a.forwards, key)
					delete(a.forwardBoot, key)
					a.endBridgeRebuildStorage(b.ID, key, boot, nil, false)
				}
			}
			a.prepared[b.ID] = boot
		}
		for _, result := range a.journal.Sandboxes[b.ID].MountResults {
			if !result.Mounted && !result.Required {
				state.Reason = "OptionalDatasetUnavailable"
				if manager.Unavailable == nil {
					manager.Unavailable = map[string]error{}
				}
				manager.Unavailable[result.Target] = storagePluginError(result.Code, result.Error)
			}
		}
		health, err := manager.HealthProfiles(ctx, ssh, b, profiles)
		if err != nil {
			a.closeForwards(b.ID)
			return state, err
		}
		for _, result := range health {
			if !result.Mounted {
				state.Reason = "OptionalDatasetUnavailable"
			}
		}
	}
	if err = a.ensureEgress(ctx, b, ep, boot); err != nil {
		return state, err
	}
	state.Ready = true
	return state, nil
}

// lifetime is a distinct agent-lifetime context; bounded operation contexts may
// expire after a successful mount without interrupting a healthy data forward.
func (a *agent) lifetime() context.Context { return a.runContext }
func (a *agent) closeForwards(sandbox string) {
	for id, f := range a.egress {
		if sandbox == "" || sandbox == id {
			f.Close()
			delete(a.egress, id)
		}
	}
	for k, f := range a.forwards {
		if sandbox == "" || strings.HasPrefix(k, sandbox+"/") {
			f.Close()
			delete(a.forwards, k)
			delete(a.forwardBoot, k)
		}
	}
	if sandbox == "" {
		clear(a.prepared)
		a.clearInternalPorts("")
		if a.sshPool != nil {
			a.sshPool.EvictAll()
		}
	} else {
		delete(a.prepared, sandbox)
		a.clearInternalPorts(sandbox)
		if a.sshPool != nil {
			a.sshPool.EvictSandbox(sandbox)
		}
	}
}

// Revocation removes data access without inventing a stopped VM state. Only
// journaled mount targets are eligible for unmount; forwards close even if the
// guest refuses cleanup, and the failure stays visible for operator recovery.
func (a *agent) suspendStorage(parent context.Context, b protocol.Sandbox, state protocol.RuntimeState) error {
	defer a.closeForwards(b.ID)
	if a.ownsHostStorage(parent, b) {
		_, err := a.stopHostStorage(parent, b, "AccessRevoked")
		return err
	}
	if state.State == "stopped" || state.State == "absent" || state.State == "deleted" {
		return nil
	}
	saved, ok := a.journal.Sandboxes[b.ID]
	if !ok {
		if len(b.Mounts) != 0 {
			return errors.New("owned mount journal unavailable")
		}
		return nil
	}
	if len(saved.Sandbox.Mounts) == 0 {
		return nil
	}
	rt := a.runtimes[saved.Sandbox.Runtime]
	if rt == nil {
		return errors.New("owned runtime unavailable")
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	ep, err := rt.Endpoint(ctx, b.ID)
	if err != nil {
		return err
	}
	return (storage.Manager{SecretDir: a.cfg.SecretDir}).UnmountProfiles(ctx, a.guest(ep), saved.Sandbox, saved.Profiles)
}

// Unmount first so healthy endpoint forwards remain available for FUSE flush.
// Cleanup is bounded. Host shares require a stopped VM to revoke the device;
// ordinary JuiceFS guests retain the existing unmount-only behavior.
func (a *agent) cleanupStorage(parent context.Context, reasons ...string) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	defer a.closeForwards("")
	failed := false
	for _, saved := range a.journal.Sandboxes {
		if a.ownsHostStorage(ctx, saved.Sandbox) {
			if _, err := a.stopHostStorage(ctx, saved.Sandbox, reasons...); err != nil {
				failed = true
			}
			continue
		}
		if len(saved.Sandbox.Mounts) == 0 {
			continue
		}
		rt := a.runtimes[saved.Sandbox.Runtime]
		if rt == nil {
			continue
		}
		state, err := rt.Inspect(ctx, saved.Sandbox.ID)
		if err == nil && state.State != "running" {
			continue
		}
		ep, err := rt.Endpoint(ctx, saved.Sandbox.ID)
		if err == nil {
			err = (storage.Manager{SecretDir: a.cfg.SecretDir}).UnmountProfiles(ctx, a.guest(ep), saved.Sandbox, saved.Profiles)
		}
		if err != nil {
			failed = true
			state.ID = saved.Sandbox.ID
			if state.State == "" {
				state.State = "unknown"
			}
			state.Ready = false
			state.Reason = "StorageCleanupIncomplete"
			a.observe(saved.Sandbox, state)
		}
	}
	if failed {
		return errors.New("owned storage cleanup incomplete; inspect node state and retry cleanup before retiring it")
	}
	return nil
}

func cleanupIdentity(b protocol.Sandbox, environment protocol.Environment) protocol.Sandbox {
	b.Environment = environment
	return b
}
