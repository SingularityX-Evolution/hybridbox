package guest

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// ValidateMetaURL disallows credentials in durable metadata/profile state.
// Passwords are supplied separately through the private stdin helper channel.
func ValidateMetaURL(raw string) error {
	if raw == "" || len(raw) > 4096 || strings.ContainsAny(raw, "\x00\r\n") {
		return errors.New("invalid metadata endpoint")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid metadata endpoint")
	}
	switch u.Scheme {
	case "redis", "rediss", "sqlite3", "postgres", "postgresql":
	default:
		return errors.New("unsupported metadata engine")
	}
	if u.User != nil {
		if _, ok := u.User.Password(); ok {
			return errors.New("metadata password must use secret reference")
		}
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("metadata endpoint query/fragment is not supported; use secret reference")
	}
	if u.Scheme != "sqlite3" && u.Host == "" {
		return errors.New("metadata endpoint host missing")
	}
	return nil
}
func ValidateMount(r MountRequest) error {
	if !protocol.ValidID(r.ID) {
		return errors.New("invalid storage dataset ID")
	}
	if r.Profile != nil {
		if r.Profile.Driver == "" || r.Profile.ID != r.ID || r.MetaURL != "" || len(r.Secrets) != 0 {
			return errors.New("invalid typed storage mount request")
		}
		if err := protocol.ValidateStorageMountTarget(r.Target); err != nil {
			return err
		}
		if err := protocol.ValidateStorageProfile(*r.Profile); err != nil {
			return errors.New("invalid typed storage profile")
		}
		allowed := map[string]bool{}
		for _, ref := range r.Profile.SecretRefs() {
			allowed[ref] = true
		}
		for ref, document := range r.PluginSecrets {
			value, ok := document["VALUE"]
			if !allowed[ref] || !ok || value == "" || len(document) != 1 || strings.ContainsRune(value, 0) || len(value) > 65536 {
				return errors.New("invalid typed storage secret document")
			}
		}
	} else {
		if len(r.PluginSecrets) != 0 || !strings.HasPrefix(r.Target, "/data/") || filepath.Clean(r.Target) != r.Target || strings.ContainsAny(r.Target, "\x00\n\r\t") {
			return errors.New("mount target must be a clean child of /data")
		}
		if r.MetaURL != "" {
			if err := ValidateMetaURL(r.MetaURL); err != nil {
				return err
			}
		}
	}
	if len(r.Network) > 0 {
		if err := ValidateEndpointMappings(r.Network); err != nil {
			return err
		}
	}
	for k, v := range r.Secrets {
		switch k {
		case "META_PASSWORD", "ACCESS_KEY", "SECRET_KEY", "SESSION_TOKEN":
		default:
			return errors.New("unsupported storage credential field")
		}
		if strings.ContainsAny(v, "\x00\r\n") || len(v) > 16384 {
			return errors.New("invalid storage credential")
		}
	}
	return nil
}
func mountDir(r MountRequest) string {
	h := sha256.Sum256([]byte(r.Target))
	return filepath.Join("/run/sbx-mounts", r.ID+"-"+hex.EncodeToString(h[:8]))
}
func handleMount(parent context.Context, action string, r MountRequest) (reply Reply) {
	if err := ValidateMount(r); err != nil {
		return Reply{Error: err.Error()}
	}
	if os.Geteuid() != 0 {
		return Reply{Error: "mount management requires guest root"}
	}
	ctx, cancel := context.WithTimeout(parent, 60*time.Second)
	defer cancel()
	if r.Profile != nil && r.Profile.Driver != "" {
		return handleTypedPluginMount(ctx, action, r)
	}
	dir := mountDir(r)
	unit := "sbx-jfs-" + filepath.Base(dir)
	mounted, ro, err := mountStatus(r.Target)
	if err != nil {
		return Reply{Error: "cannot inspect mount table"}
	}
	if action == "mount-health" {
		raw, readErr := os.ReadFile(filepath.Join(dir, "mount.json"))
		var record MountRequest
		if readErr != nil || json.Unmarshal(raw, &record) != nil || record.ID != r.ID || record.Target != r.Target || record.ReadOnly != ro {
			return Reply{Error: "mount ownership or mode does not match recorded dataset"}
		}
		if len(record.Network) > 0 && quietCommand(ctx, "/usr/bin/systemctl", "is-active", "--quiet", networkUnit(dir)) != nil {
			return Reply{Error: "storage network unavailable"}
		}
		if mounted && quietCommand(ctx, "/usr/bin/stat", "-f", "--", r.Target) != nil {
			return Reply{Error: "dataset filesystem is unresponsive"}
		}
		return Reply{Mounted: mounted, ReadOnly: ro}
	}
	if action == "unmount" {
		if _, statErr := os.Stat(dir); statErr == nil && !ownedMount(dir, r) {
			return Reply{Error: "refusing to stop an unowned dataset"}
		}
		if mounted && !ownedMount(dir, r) {
			return Reply{Error: "refusing to unmount an unowned dataset"}
		}
		// Detach the published mount before stopping its namespaced FUSE
		// process; otherwise that process can wait on an externally held mount.
		recordRaw, _ := os.ReadFile(filepath.Join(dir, "mount.json"))
		var record MountRequest
		_ = json.Unmarshal(recordRaw, &record)
		if mounted && len(record.Network) > 0 {
			if err = quietCommand(ctx, "/bin/umount", "-i", r.Target); err != nil {
				return Reply{Error: "cannot detach published dataset mount"}
			}
		}
		if err = stopOwnedUnit(ctx, unit); err != nil {
			return Reply{Error: "dataset unit did not stop"}
		}
		mounted, _, err = mountStatus(r.Target)
		if err != nil {
			return Reply{Error: "cannot inspect mount after stop"}
		}
		if mounted {
			cmd := exec.CommandContext(ctx, "/usr/local/bin/juicefs", "umount", r.Target)
			cmd.Stdout = io.Discard
			cmd.Stderr = io.Discard
			if err = cmd.Run(); err != nil {
				return Reply{Error: "dataset unmount failed"}
			}
		}
		if err = stopOwnedUnit(ctx, networkUnit(dir)); err != nil {
			return Reply{Error: "storage network unit did not stop"}
		}
		if err = os.RemoveAll(dir); err != nil {
			return Reply{Error: "temporary credential cleanup failed"}
		}
		return Reply{}
	}
	if r.MetaURL == "" {
		return Reply{Error: "metadata endpoint missing"}
	}
	if mounted && (!ownedMount(dir, r) || ro != r.ReadOnly) {
		return Reply{Error: "existing mount does not match requested dataset"}
	}
	if mounted {
		recordRaw, _ := os.ReadFile(filepath.Join(dir, "mount.json"))
		var record MountRequest
		if json.Unmarshal(recordRaw, &record) != nil || (len(record.Network) > 0) != (len(r.Network) > 0) {
			return Reply{Error: "changing dataset network mode requires unmount"}
		}
	}
	if !mounted {
		if err = safeMkdir(r.Target, 0755); err != nil {
			return Reply{Error: "mount path is unsafe or inaccessible"}
		}
		if err = safeMkdir(dir, 0700); err != nil {
			return Reply{Error: "temporary credential directory unavailable"}
		}
		// Record ownership before creating either unit. A failed initial mount
		// cleans only this recorded attempt, with a deadline independent of the
		// canceled request. Existing healthy mounts are never rollback targets.
		record := r
		record.Secrets = nil
		raw, _ := json.Marshal(record)
		if err = os.WriteFile(filepath.Join(dir, "mount.json"), raw, 0600); err != nil {
			return Reply{Error: "cannot record dataset ownership"}
		}
		defer func() {
			if reply.Error == "" {
				return
			}
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cleanupCancel()
			cleanup := handleMount(cleanupCtx, "unmount", MountRequest{ID: r.ID, Target: r.Target})
			if cleanup.Error != "" {
				reply.Error += "; owned mount cleanup incomplete"
			}
		}()
	}
	if len(r.Network) > 0 {
		if err = safeMkdir(dir, 0700); err != nil {
			return Reply{Error: "storage network directory unavailable"}
		}
		if err = prepareStorageNetwork(ctx, dir, r.Network); err != nil {
			return Reply{Error: "storage network unavailable"}
		}
	}
	if mounted {
		return Reply{Mounted: true, ReadOnly: ro}
	}
	env := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}
	for k, v := range r.Secrets {
		if k == "META_PASSWORD" {
			secretPath := filepath.Join(dir, "meta-password")
			if err = os.WriteFile(secretPath, []byte(v), 0600); err != nil {
				return Reply{Error: "cannot stage metadata credential"}
			}
			env = append(env, "META_PASSWORD_FILE="+secretPath)
		} else {
			env = append(env, k+"="+v)
		}
	}
	// systemd owns the foreground FUSE process independently of this short-lived
	// SSH helper. Secret values live in an EnvironmentFile under /run, not in
	// systemctl argv, a persisted unit file, an image or journal output.
	var envFile strings.Builder
	for _, entry := range env {
		key, value, _ := strings.Cut(entry, "=")
		envFile.WriteString(key + "=\"" + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + "\"\n")
	}
	envPath := filepath.Join(dir, "environment")
	if err = os.WriteFile(envPath, []byte(envFile.String()), 0600); err != nil {
		return Reply{Error: "cannot stage storage credentials"}
	}
	_ = quietCommand(ctx, "/usr/bin/systemctl", "stop", unit)
	args := []string{"--quiet", "--collect", "--unit=" + unit, "--property=Type=exec", "--property=EnvironmentFile=" + envPath, "--property=StandardOutput=null", "--property=StandardError=null", "--", "/usr/local/bin/juicefs", "--no-agent", "mount", "--no-syslog", "--no-usage-report", "--cache-size=256", "--metrics=127.0.0.1:0", "-o", "allow_other"}
	if len(r.Network) > 0 {
		// Keep the original endpoint hostnames for Redis TLS and object-store TLS
		// validation; only this mount unit sees the fixed loopback resolutions.
		args = append([]string{"--property=BindReadOnlyPaths=" + filepath.Join(dir, "hosts") + ":/etc/hosts"}, args...)
	}
	if r.ReadOnly {
		args = append(args, "--read-only")
	}
	args = append(args, r.MetaURL, r.Target)
	if err = quietCommand(ctx, "/usr/bin/systemd-run", args...); err != nil {
		return Reply{Error: "JuiceFS mount failed; credentials and endpoint output withheld"}
	}
	for i := 0; i < 300; i++ {
		if len(r.Network) > 0 {
			if _, publishErr := publishNamespacedMount(ctx, unit, r.Target); publishErr != nil {
				_ = quietCommand(ctx, "/usr/bin/systemctl", "stop", unit)
				return Reply{Error: "cannot publish namespaced dataset mount: " + publishErr.Error()}
			}
		}
		mounted, ro, err = mountStatus(r.Target)
		if err == nil && mounted {
			break
		}
		if i > 0 && i%5 == 0 && quietCommand(ctx, "/usr/bin/systemctl", "is-active", "--quiet", unit) != nil {
			return Reply{Error: "JuiceFS process exited before mount became ready"}
		}
		select {
		case <-ctx.Done():
			return Reply{Error: "mount readiness timed out"}
		case <-time.After(100 * time.Millisecond):
		}
	}
	// JuiceFS 1.3.1 enforces --read-only in its metadata client but omits the
	// kernel ro mount flag. Add the VFS restriction and verify both our owned
	// request and mountinfo rather than treating a normal rw mount as read-only.
	if mounted && r.ReadOnly && !ro {
		// -i avoids invoking the installed mount.fuse.juicefs helper with a
		// remount device name; bind-remount updates the existing VFS mount only.
		if err = quietCommand(ctx, "/bin/mount", "-i", "-o", "remount,bind,ro", r.Target); err != nil {
			_ = quietCommand(ctx, "/usr/bin/systemctl", "stop", unit)
			return Reply{Error: "cannot enforce read-only VFS mount"}
		}
		mounted, ro, err = mountStatus(r.Target)
	}
	if !mounted || ro != r.ReadOnly {
		_ = quietCommand(ctx, "/usr/bin/systemctl", "stop", unit)
		return Reply{Error: "JuiceFS mount did not reach required mode"}
	}
	return Reply{Mounted: true, ReadOnly: ro}
}

// A scoped hosts file requires a systemd mount namespace. FUSE mounts made in
// that namespace cannot propagate to the guest's main namespace. Bind the
// verified FUSE mount out through the unit's /proc root so users see the same
// filesystem while the FUSE process retains its private hostname resolution.
func publishNamespacedMount(ctx context.Context, unit, target string) (bool, error) {
	if mounted, _, err := mountStatus(target); mounted || err != nil {
		return mounted, err
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--property=MainPID", "--value", unit)
	raw, err := cmd.Output()
	if err != nil {
		return false, nil
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid < 2 {
		return false, nil
	}
	proc := filepath.Join("/proc", strconv.Itoa(pid))
	file, err := os.Open(filepath.Join(proc, "mountinfo"))
	if err != nil {
		return false, nil
	}
	mounted, _, err := parseMountInfo(file, target)
	_ = file.Close()
	if err != nil || !mounted {
		return false, err
	}
	if err = cloneMount(pid, target); err != nil {
		return false, err
	}
	if mounted, _, err = mountStatus(target); err != nil || !mounted {
		_ = quietCommand(ctx, "/bin/umount", "-i", target)
		return false, errors.New("published mount is not JuiceFS")
	}
	return true, nil
}
func quietCommand(ctx context.Context, path string, args ...string) error {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	return cmd.Run()
}

func stopOwnedUnit(ctx context.Context, unit string) error {
	if err := quietCommand(ctx, "/usr/bin/systemctl", "stop", unit); err == nil {
		return nil
	}
	// Transient units disappear after they finish. Treat only explicit absent
	// or inactive state as stopped; a timeout/permission failure is not success.
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--property=LoadState", "--property=ActiveState", unit)
	raw, err := cmd.Output()
	if err != nil {
		return errors.New("cannot verify unit stopped")
	}
	state := string(raw)
	if strings.Contains(state, "LoadState=not-found\n") || strings.Contains(state, "ActiveState=inactive\n") || strings.Contains(state, "ActiveState=failed\n") {
		return nil
	}
	return errors.New("owned unit is still active")
}
func ownedMount(dir string, want MountRequest) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "mount.json"))
	if err != nil {
		return false
	}
	var got MountRequest
	if json.Unmarshal(raw, &got) != nil {
		return false
	}
	return got.ID == want.ID && got.Target == want.Target && (want.MetaURL == "" || want.MetaURL == got.MetaURL)
}
func safeMkdir(path string, mode os.FileMode) error {
	clean := filepath.Clean(path)
	current := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			if err = os.Mkdir(current, mode); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("path contains symlink or non-directory")
		}
	}
	return nil
}
func mountStatus(target string) (bool, bool, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false, false, err
	}
	defer f.Close()
	return parseMountInfo(f, target)
}
func parseMountInfo(r io.Reader, target string) (bool, bool, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		parts := strings.SplitN(scanner.Text(), " - ", 2)
		if len(parts) != 2 {
			continue
		}
		left := strings.Fields(parts[0])
		right := strings.Fields(parts[1])
		if len(left) < 6 || len(right) < 3 {
			continue
		}
		path := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(left[4])
		if path != target {
			continue
		}
		if !strings.HasPrefix(right[0], "fuse") {
			return false, false, fmt.Errorf("target is occupied by another filesystem")
		}
		ro := false
		for _, v := range strings.Split(left[5], ",") {
			if v == "ro" {
				ro = true
			}
		}
		return true, ro, nil
	}
	return false, false, scanner.Err()
}
