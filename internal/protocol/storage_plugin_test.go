package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestStorageCredentialLineRules(t *testing.T) {
	for _, plugin := range StoragePlugins(true).Plugins {
		if !plugin.Instantiable {
			continue
		}
		t.Run(plugin.Driver, func(t *testing.T) {
			values := map[string]string{}
			for _, field := range plugin.SecretFields {
				values[field.Key] = rand.Text()
			}
			if plugin.Driver == StorageDriverSSHFS {
				pub, priv, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal("could not generate test key")
				}
				block, err := ssh.MarshalPrivateKey(priv, "")
				if err != nil {
					t.Fatal("could not encode test key")
				}
				key, err := ssh.NewPublicKey(pub)
				if err != nil {
					t.Fatal("could not encode test public key")
				}
				values["private_key"] = string(pem.EncodeToMemory(block))
				host := string(ssh.MarshalAuthorizedKey(key))
				values["known_hosts"] = "one.example " + host + "two.example " + host
			}
			if _, err := CheckStorageCredentials(plugin.Driver, values); err != nil {
				t.Fatal("valid credential fields rejected")
			}
			for _, field := range plugin.SecretFields {
				original := values[field.Key]
				controls := []byte{0}
				if field.InputKind == "password" {
					for i := byte(1); i < 32; i++ {
						controls = append(controls, i)
					}
					controls = append(controls, 127)
				}
				for _, control := range controls {
					values[field.Key] = original + string(control)
					if _, err := CheckStorageCredentials(plugin.Driver, values); err == nil || strings.Contains(err.Error(), original) {
						t.Fatalf("unsafe handling of %s control byte %d", field.Key, control)
					}
				}
				values[field.Key] = original
			}
		})
	}
}

func validTypedProfiles() []StorageProfile {
	return []StorageProfile{
		{ID: "layer", Name: "layer", Project: "project", Driver: StorageDriverLayerFS, LayerFS: &LayerFSConfig{StoreName: "agents", Branch: "main", StoreDSNSecretRef: "layer-dsn", Endpoint: "https://objects.example", Bucket: "agent-data", AccessKeySecretRef: "layer-access", SecretKeySecretRef: "layer-secret"}},
		{ID: "juice", Name: "juice", Project: "project", Driver: StorageDriverJuiceFS, JuiceFS: &JuiceFSConfig{VolumeName: "shared", MetaURLSecretRef: "juice-meta", StorageType: "s3", Bucket: "shared-data", Endpoint: "https://objects.example", AccessKeySecretRef: "juice-access", SecretKeySecretRef: "juice-secret"}},
		{ID: "ssh", Name: "ssh", Project: "project", Driver: StorageDriverSSHFS, SSHFS: &SSHFSConfig{Host: "storage.example", User: "agent", RemotePath: "/srv/data", KnownHostsSecretRef: "ssh-known", PrivateKeySecretRef: "ssh-key", StrictHostKeyChecking: "yes"}},
		{ID: "oss", Name: "oss", Project: "project", Driver: StorageDriverOSSFS, OSSFS: &OSSFSConfig{Endpoint: "https://oss.example", Bucket: "agent-data", Region: "test-region", Prefix: "team/data", UsePathStyle: true, AccessKeyIDSecretRef: "oss-access", SecretAccessKeySecretRef: "oss-secret"}},
	}
}

func TestTypedStorageProfilesValidateAndNormalize(t *testing.T) {
	for _, p := range validTypedProfiles() {
		t.Run(p.Driver, func(t *testing.T) {
			if err := ValidateStorageProfile(p); err != nil {
				t.Fatal(err)
			}
			n, err := NormalizeStorageProfile(p)
			if err != nil {
				t.Fatal(err)
			}
			if n.Driver != p.Driver || len(n.SecretRefs()) == 0 {
				t.Fatalf("normalization lost typed data: %+v", n)
			}
			raw, _ := json.Marshal(n)
			for _, forbidden := range []string{"postgres://user:password", "PRIVATE KEY", "secret-value"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("profile exposed %q", forbidden)
				}
			}
		})
	}
}

func TestLegacyStorageProfileNormalizationIsNarrow(t *testing.T) {
	for _, raw := range []string{"postgres://metadata.example/hybridbox", "postgresql://metadata.example/hybridbox", "redis://metadata.example/0", "rediss://metadata.example/0", "sqlite3:///workspace/meta.db"} {
		p := StorageProfile{ID: "legacy", Name: "legacy", Project: "project", MetaURL: raw}
		if err := ValidateStorageProfile(p); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		n, err := NormalizeStorageProfile(p)
		if err != nil || n.Driver != StorageDriverJuiceFS || n.JuiceFS != nil || n.MetaURL != raw {
			t.Fatalf("legacy normalization changed shape: %+v, %v", n, err)
		}
	}
	for _, p := range []StorageProfile{
		{ID: "unknown", Name: "unknown", Project: "project", Driver: "other", MetaURL: "postgres://metadata.example/db"},
		{ID: "unknown", Name: "unknown", Project: "project", MetaURL: "example://volume"},
		{ID: "unknown", Name: "unknown", Project: "project", JuiceFS: &JuiceFSConfig{VolumeName: "v", MetaURLSecretRef: "meta"}},
		{ID: "legacy", Name: "legacy", Project: "project", MetaURL: "postgres://user:password@metadata.example/db"},
	} {
		if err := ValidateStorageProfile(p); err == nil {
			t.Fatalf("invalid legacy or unknown profile accepted: %+v", p)
		}
	}
}

func TestStorageDriverSpecificValidation(t *testing.T) {
	ssh := validTypedProfiles()[2]
	ssh.SSHFS.Port = 0
	ssh.SSHFS.StrictHostKeyChecking = ""
	if err := ValidateStorageProfile(ssh); err != nil {
		t.Fatal(err)
	}
	normalized, _ := NormalizeStorageProfile(ssh)
	if normalized.SSHFS.Port != 22 || normalized.SSHFS.StrictHostKeyChecking != "yes" {
		t.Fatalf("SSH defaults not applied: %+v", normalized.SSHFS)
	}
	for _, mutate := range []func(*StorageProfile){
		func(p *StorageProfile) { p.SSHFS.StrictHostKeyChecking = "no" },
		func(p *StorageProfile) { p.SSHFS.StrictHostKeyChecking = "accept-new" },
		func(p *StorageProfile) { p.SSHFS.KnownHostsSecretRef = ""; p.SSHFS.HostKeyFingerprint = "" },
		func(p *StorageProfile) { p.SSHFS.HostKeyFingerprint = "SHA256:abcdefghijklmnopqrstuvwxyz123456" },
		func(p *StorageProfile) { p.SSHFS.Port = 65536 },
		func(p *StorageProfile) { p.SSHFS.Host = "-oProxyCommand=bad" },
		func(p *StorageProfile) { p.SSHFS.RemotePath = "-oBad" },
	} {
		p := validTypedProfiles()[2]
		mutate(&p)
		if err := ValidateStorageProfile(p); err == nil {
			t.Fatal("unsafe SSHFS profile accepted")
		}
	}

	oss := validTypedProfiles()[3]
	oss.OSSFS.Prefix = "../escape"
	if err := ValidateStorageProfile(oss); err == nil {
		t.Fatal("escaping OSS prefix accepted")
	}
	layer := validTypedProfiles()[0]
	layer.LayerFS.StoreName = "-option"
	if err := ValidateStorageProfile(layer); err == nil {
		t.Fatal("option injection through store name accepted")
	}
	juice := validTypedProfiles()[1]
	juice.JuiceFS.MetaURLSecretRef = ""
	if err := ValidateStorageProfile(juice); err == nil {
		t.Fatal("typed JuiceFS accepted without a secret reference")
	}
}

func TestStorageMountTargetContainment(t *testing.T) {
	for _, target := range []string{"/data/agent", "/data/a", "/data/agent-2"} {
		if err := ValidateStorageMountTarget(target); err != nil {
			t.Errorf("%s: %v", target, err)
		}
	}
	for _, target := range []string{"", "/data", "/data/", "/data/a/b", "/data/../etc", "/workspace/data", "/run/data", "/etc/data", "/home/data", "/data/.hidden", "/data/-option", "/data/a\x00", "/data/a\n", "data/a", "/data//a"} {
		if err := ValidateStorageMountTarget(target); err == nil {
			t.Errorf("unsafe target accepted: %q", target)
		}
	}
}

func TestStorageProfileRejectsMismatchedAndMultipleConfigs(t *testing.T) {
	p := validTypedProfiles()[0]
	p.JuiceFS = validTypedProfiles()[1].JuiceFS
	if err := ValidateStorageProfile(p); err == nil {
		t.Fatal("multiple configs accepted")
	}
	p = validTypedProfiles()[0]
	p.Driver = StorageDriverJuiceFS
	if err := ValidateStorageProfile(p); err == nil {
		t.Fatal("mismatched config accepted")
	}
	p = validTypedProfiles()[0]
	p.LayerFS.Endpoint = "https://user:password@objects.example"
	if err := ValidateStorageProfile(p); err == nil {
		t.Fatal("credentialed endpoint accepted")
	}
}

func TestStorageBackendDisjointUnion(t *testing.T) {
	host := StorageProfile{ID: "data", Name: "data", Project: "p", ReadOnly: true, MetaURL: "host://data"}
	legacy := host
	legacy.MetaURL = "redis://metadata.example/0"
	legacy.SecretRef = "key"
	for _, p := range []StorageProfile{host, legacy} {
		if err := ValidateStorageProfile(p); err != nil {
			t.Fatal(err)
		}
		for _, typed := range validTypedProfiles() {
			for _, driver := range []string{"", typed.Driver} {
				mixed := typed
				mixed.ID, mixed.MetaURL, mixed.ReadOnly, mixed.Driver = p.ID, p.MetaURL, true, driver
				if ValidateStorageProfile(mixed) == nil {
					t.Fatalf("mixed backend accepted for %s", typed.Driver)
				}
			}
		}
	}
	host.SecretRef = legacy.SecretRef
	if ValidateStorageProfile(host) == nil {
		t.Fatal("host with a legacy secret accepted")
	}
	typed := validTypedProfiles()[0]
	typed.SecretRef = legacy.SecretRef
	if ValidateStorageProfile(typed) == nil {
		t.Fatal("typed config with a legacy secret accepted")
	}
	typed = validTypedProfiles()[0]
	typed.Driver = StorageDriverJuiceFS
	if ValidateStorageProfile(typed) == nil {
		t.Fatal("mismatched typed config accepted")
	}
}
