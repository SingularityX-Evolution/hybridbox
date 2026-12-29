package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func pluginTestProfile(driver string) (protocol.StorageProfile, map[string]map[string]string) {
	p := protocol.StorageProfile{ID: "data", Name: "data", Project: "project", Driver: driver}
	secrets := map[string]map[string]string{}
	add := func(ref, value string) {
		secrets[ref] = map[string]string{"VALUE": value}
	}
	switch driver {
	case protocol.StorageDriverLayerFS:
		p.LayerFS = &protocol.LayerFSConfig{StoreName: "agents", Branch: "main", StoreDSNSecretRef: "dsn", Endpoint: "https://objects.example", Bucket: "agent-data", AccessKeySecretRef: "access", SecretKeySecretRef: "secret"}
		add("dsn", "postgres://user:dsn-secret@metadata.example/db")
		add("access", "layer-access-secret")
		add("secret", "layer-secret-value")
	case protocol.StorageDriverJuiceFS:
		p.JuiceFS = &protocol.JuiceFSConfig{VolumeName: "shared", MetaURLSecretRef: "meta", StorageType: "s3", Bucket: "agent-data", AccessKeySecretRef: "access", SecretKeySecretRef: "secret"}
		add("meta", "postgres://user:meta-secret@metadata.example/db")
		add("access", "juice-access-secret")
		add("secret", "juice-secret-value")
	case protocol.StorageDriverSSHFS:
		p.SSHFS = &protocol.SSHFSConfig{Host: "storage.example", Port: 22, User: "agent", RemotePath: "/srv/data", KnownHostsSecretRef: "known", PrivateKeySecretRef: "key", StrictHostKeyChecking: "yes"}
		add("known", "storage.example ssh-ed25519 known-host-secret\n")
		add("key", "-----BEGIN PRIVATE KEY-----\nprivate-key-secret\n-----END PRIVATE KEY-----\n")
	case protocol.StorageDriverOSSFS:
		p.OSSFS = &protocol.OSSFSConfig{Endpoint: "https://objects.example", Bucket: "agent-data", Region: "test-region", Prefix: "team/data", UsePathStyle: true, AccessKeyIDSecretRef: "access", SecretAccessKeySecretRef: "secret"}
		add("access", "oss-access-secret")
		add("secret", "oss-secret-value")
	}
	return p, secrets
}

func allPluginSecrets(profiles ...map[string]map[string]string) []string {
	var out []string
	for _, secrets := range profiles {
		for _, document := range secrets {
			out = append(out, document["VALUE"])
		}
	}
	return out
}

func writeFakePlugin(t *testing.T, dir, driver, log string, secretValues []string) {
	t.Helper()
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + log + ".argv\n: > " + log + ".modes\n"
	for _, value := range secretValues {
		// Secrets are fixtures only. The fake plugin fails if any appears in argv.
		script += "case \" $* \" in *'" + value + "'*) exit 71;; esac\n"
	}
	script += "for file in \"$@\"; do\n"
	script += "  if [ -f \"$file\" ]; then\n"
	script += "    case \"$(uname -s)\" in\n"
	script += "      Darwin) mode=$(stat -f '%Lp' \"$file\") || exit 1 ;;\n"
	script += "      *) mode=$(stat -c '%a' \"$file\") || exit 1 ;;\n"
	script += "    esac\n"
	script += "    printf '%s\\n' \"$mode\" >> " + log + ".modes\n"
	script += "  fi\ndone\n"
	if driver == protocol.StorageDriverSSHFS {
		script += "case \" $* \" in *'--strict-host-key-checking=yes'*) ;; *) exit 72;; esac\n"
	}
	if err := os.WriteFile(filepath.Join(dir, driver), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
}

func pluginTestRegistry(t *testing.T, driver string, secrets map[string]map[string]string) (StorageRegistry, *fuseStorageDriver, string, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake plugin fixture requires POSIX")
	}
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.Mkdir(binDir, 0700); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(root, "plugin")
	writeFakePlugin(t, binDir, driver, log, allPluginSecrets(secrets))
	fuse := filepath.Join(root, "fuse")
	if err := os.WriteFile(fuse, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	r := storageDrivers(Config{StoragePluginDir: binDir, StorageRuntimeDir: filepath.Join(root, "runtime"), FuseDevicePath: fuse})
	d := r[typedPlugin(driver)].(*fuseStorageDriver)
	d.Engine.MountRoot = filepath.Join(root, "data")
	return r, d, log, root
}

func TestTypedPluginMountsNeverExposeSecretsInArgvAndCleanCredentials(t *testing.T) {
	for _, driver := range []string{protocol.StorageDriverLayerFS, protocol.StorageDriverJuiceFS, protocol.StorageDriverSSHFS, protocol.StorageDriverOSSFS} {
		t.Run(driver, func(t *testing.T) {
			p, secrets := pluginTestProfile(driver)
			r, d, log, root := pluginTestRegistry(t, driver, secrets)
			mount := protocol.Mount{Dataset: p.ID, Target: "/data/agent", Required: true, ReadOnly: true}
			if err := r.Mount(context.Background(), p, mount, secrets); err != nil {
				t.Fatal(err)
			}
			argv, err := os.ReadFile(log + ".argv")
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range allPluginSecrets(secrets) {
				trimmed := strings.TrimSpace(secret)
				if strings.Contains(string(argv), secret) || trimmed != "" && strings.Contains(string(argv), trimmed) {
					t.Fatalf("secret exposed in argv: %s", argv)
				}
			}
			for _, required := range []string{"mount", "--read-only", filepath.Join(d.Engine.MountRoot, "agent")} {
				if !strings.Contains(string(argv), required) {
					t.Fatalf("missing argv %q: %s", required, argv)
				}
			}
			modes, err := os.ReadFile(log + ".modes")
			if err != nil {
				t.Fatal(err)
			}
			if lines := strings.Fields(string(modes)); len(lines) != len(secrets) {
				t.Fatalf("staged %d credentials, want %d: %s", len(lines), len(secrets), modes)
			} else {
				for _, mode := range lines {
					if mode != "600" {
						t.Fatalf("credential mode %s is not 0600", mode)
					}
				}
			}
			entries, err := os.ReadDir(d.Engine.RuntimeDir)
			if err != nil || len(entries) != 0 {
				t.Fatalf("transient credentials not cleaned: %v %v", entries, err)
			}
			healthy, err := r.Health(context.Background(), p, mount)
			if err != nil || !healthy {
				t.Fatalf("mounted plugin not healthy: %v %v", healthy, err)
			}
			if err := r.Mount(context.Background(), p, mount, secrets); err == nil {
				t.Fatal("duplicate active mount accepted")
			}
			if _, err := os.Stat(filepath.Join(root, "runtime")); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTypedPluginFailureAlsoCleansCredentials(t *testing.T) {
	p, secrets := pluginTestProfile(protocol.StorageDriverJuiceFS)
	r, d, _, _ := pluginTestRegistry(t, protocol.StorageDriverJuiceFS, secrets)
	if err := os.Chmod(d.binary, 0700); err != nil {
		t.Fatal(err)
	}
	withFailure := "#!/bin/sh\nexit 1\n"
	if err := os.WriteFile(d.binary, []byte(withFailure), 0700); err != nil {
		t.Fatal(err)
	}
	err := r.Mount(context.Background(), p, protocol.Mount{Dataset: p.ID, Target: "/data/agent"}, secrets)
	var diagnostic *protocol.StorageDiagnostic
	if !errors.As(err, &diagnostic) || diagnostic.Code != protocol.StorageMountFailed {
		t.Fatalf("unexpected mount error: %v", err)
	}
	entries, readErr := os.ReadDir(d.Engine.RuntimeDir)
	if readErr != nil || len(entries) != 0 {
		t.Fatalf("failed mount retained credentials: %v %v", entries, readErr)
	}
}

func TestStoragePluginAndFuseDiagnostics(t *testing.T) {
	p, secrets := pluginTestProfile(protocol.StorageDriverOSSFS)
	r, d, _, _ := pluginTestRegistry(t, protocol.StorageDriverOSSFS, secrets)
	if err := os.Remove(d.binary); err != nil {
		t.Fatal(err)
	}
	err := r.Mount(context.Background(), p, protocol.Mount{Dataset: p.ID, Target: "/data/agent"}, secrets)
	var diagnostic *protocol.StorageDiagnostic
	if !errors.As(err, &diagnostic) || diagnostic.Code != protocol.StoragePluginNotInstalled {
		t.Fatalf("missing plugin diagnostic: %v", err)
	}
	writeFakePlugin(t, filepath.Dir(d.binary), d.name, filepath.Join(t.TempDir(), "plugin"), allPluginSecrets(secrets))
	if err := os.Remove(d.Engine.FuseDevice); err != nil {
		t.Fatal(err)
	}
	err = r.Mount(context.Background(), p, protocol.Mount{Dataset: p.ID, Target: "/data/agent"}, secrets)
	if !errors.As(err, &diagnostic) || diagnostic.Code != protocol.FuseUnavailable {
		t.Fatalf("missing FUSE diagnostic: %v", err)
	}
}

func TestStorageMountTargetRejectsSymlink(t *testing.T) {
	p, secrets := pluginTestProfile(protocol.StorageDriverLayerFS)
	r, d, _, _ := pluginTestRegistry(t, protocol.StorageDriverLayerFS, secrets)
	if err := os.MkdirAll(d.Engine.MountRoot, 0755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(d.Engine.MountRoot, "agent")); err != nil {
		t.Fatal(err)
	}
	err := r.Mount(context.Background(), p, protocol.Mount{Dataset: p.ID, Target: "/data/agent"}, secrets)
	var diagnostic *protocol.StorageDiagnostic
	if !errors.As(err, &diagnostic) || diagnostic.Code != protocol.InvalidMountTarget {
		t.Fatalf("symlink target accepted: %v", err)
	}
}

func TestStorageUnmountRetriesAndRemovesOwnedDirectory(t *testing.T) {
	p, secrets := pluginTestProfile(protocol.StorageDriverSSHFS)
	r, d, _, root := pluginTestRegistry(t, protocol.StorageDriverSSHFS, secrets)
	mount := protocol.Mount{Dataset: p.ID, Target: "/data/agent"}
	if err := r.Mount(context.Background(), p, mount, secrets); err != nil {
		t.Fatal(err)
	}
	attempts := filepath.Join(root, "unmount-attempts")
	argvLog := filepath.Join(root, "unmount-argv")
	fake := filepath.Join(root, "fusermount3")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" >> " + argvLog + "\nprintf 'x\\n' >> " + attempts + "\ncount=$(wc -l < " + attempts + ")\n[ \"$count\" -ge 3 ]\n"
	if err := os.WriteFile(fake, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	d.Engine.LookPath = func(name string) (string, error) {
		if name == "fusermount3" {
			return fake, nil
		}
		return "", os.ErrNotExist
	}
	if err := r.Unmount(context.Background(), p, mount); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(attempts)
	if len(strings.Fields(string(raw))) != 3 {
		t.Fatalf("unmount attempts = %q", raw)
	}
	if _, err := os.Lstat(filepath.Join(d.Engine.MountRoot, "agent")); !os.IsNotExist(err) {
		t.Fatalf("mount directory retained: %v", err)
	}
	if healthy, _ := r.Health(context.Background(), p, mount); healthy {
		t.Fatal("unmounted plugin still healthy")
	}
	for _, secret := range allPluginSecrets(secrets) {
		raw, _ := os.ReadFile(argvLog)
		if strings.Contains(string(raw), strings.TrimSpace(secret)) {
			t.Fatal("unmount argv exposed a secret")
		}
	}
}

func TestStorageAdapterGoldenArgv(t *testing.T) {
	for driver, want := range map[string]string{
		"layerfs": "mount --store agents --dsn-file store-dsn --branch main --endpoint https://objects.example --bucket agent-data --access-key-file access-key --secret-key-file secret-key --read-only T",
		"juicefs": "mount --volume shared --meta-url-file meta-url --storage s3 --endpoint https://objects.example --bucket agent-data --access-key-file access-key --secret-key-file secret-key --read-only T",
		"sshfs":   "mount --host storage.example --port 22 --user agent --remote-path /srv/data --strict-host-key-checking=yes --identity-file private-key --known-hosts-file known-hosts --read-only T",
		"ossfs":   "mount --endpoint https://objects.example --bucket agent-data --region test-region --prefix team/data --use-path-style --access-key-id-file access-key-id --secret-access-key-file secret-access-key --read-only T",
	} {
		t.Run(driver, func(t *testing.T) {
			p, secrets := pluginTestProfile(driver)
			if p.JuiceFS != nil {
				p.JuiceFS.Endpoint = "https://objects.example"
			}
			r, d, log, _ := pluginTestRegistry(t, driver, secrets)
			if err := r.Mount(t.Context(), p, protocol.Mount{Dataset: p.ID, Target: "/data/test", ReadOnly: true}, secrets); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(log + ".argv")
			if err != nil {
				t.Fatal(err)
			}
			args := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
			for i, arg := range args {
				if i > 0 && strings.HasSuffix(args[i-1], "-file") {
					if filepath.Dir(filepath.Dir(arg)) != d.Engine.RuntimeDir {
						t.Fatal("wrong credential scope")
					}
					args[i] = filepath.Base(arg)
				}
			}
			if args[len(args)-1] != filepath.Join(d.Engine.MountRoot, "test") {
				t.Fatal("wrong mount path")
			}
			args[len(args)-1] = "T"
			if !reflect.DeepEqual(args, strings.Fields(want)) {
				t.Fatalf("argv %q", args)
			}
		})
	}
}

func TestStorageLauncherInheritedDescriptors(t *testing.T) {
	p, secrets := pluginTestProfile("juicefs")
	r, d, _, root := pluginTestRegistry(t, "juicefs", secrets)
	pidFile := filepath.Join(root, "child")
	if err := os.WriteFile(d.binary, []byte("#!/bin/sh\nsleep 30 &\necho $! > "+pidFile+"\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err := r.Mount(t.Context(), p, protocol.Mount{Dataset: p.ID, Target: "/data/sample"}, secrets)
	elapsed := time.Since(start)
	raw, readErr := os.ReadFile(pidFile)
	pid, parseErr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if readErr != nil || parseErr != nil || pid <= 1 {
		t.Fatal("launcher did not create fixture process", err)
	}
	child, findErr := os.FindProcess(pid)
	if findErr != nil {
		t.Fatal(findErr)
	}
	defer child.Release()
	if err := child.Kill(); err != nil {
		t.Fatal("fixture was no longer running", err)
	}
	if err != nil || elapsed > 2*time.Second {
		t.Fatalf("launcher completion took %s: %v", elapsed, err)
	}
}

func TestStorageUnmountToolArguments(t *testing.T) {
	for _, tc := range []struct {
		name               string
		only, fail, cancel bool
	}{
		{"umount-only", true, false, false}, {"fallback", false, false, false}, {"exhausted", false, true, false}, {"cancelled", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, secrets := pluginTestProfile("sshfs")
			r, d, _, root := pluginTestRegistry(t, "sshfs", secrets)
			target := filepath.Join(d.Engine.MountRoot, "test")
			var want []string
			log := filepath.Join(root, "attempts")
			for _, name := range []string{"fusermount3", "fusermount", "umount"} {
				if tc.only && name != "umount" {
					continue
				}
				flag := "-u"
				exit := "exit 1"
				if name == "umount" {
					flag = "--"
					if !tc.fail {
						exit = "exit 0"
					}
				}
				script := "#!/bin/sh\nprintf '%s %s %s\\n' " + name + " \"$1\" \"$2\" >> " + log + "\n" + exit + "\n"
				if err := os.WriteFile(filepath.Join(root, name), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
				want = append(want, name+" "+flag+" "+target)
			}
			d.Engine.LookPath = func(name string) (string, error) {
				path := filepath.Join(root, name)
				_, err := os.Stat(path)
				return path, err
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			err := r.Unmount(ctx, p, protocol.Mount{Dataset: p.ID, Target: "/data/test"})
			if (err != nil) != (tc.fail || tc.cancel) {
				t.Fatalf("unmount: %v", err)
			}
			raw, _ := os.ReadFile(log)
			expected := strings.Join(want, "\n") + "\n"
			if tc.fail {
				expected = strings.Repeat(expected, 3)
			}
			if tc.cancel {
				expected = ""
			}
			if string(raw) != expected {
				t.Fatalf("unexpected fallback: %q", raw)
			}
		})
	}
}
