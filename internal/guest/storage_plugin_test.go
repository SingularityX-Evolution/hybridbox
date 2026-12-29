package guest

import (
	"testing"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func TestTypedMountRequestValidation(t *testing.T) {
	profile := protocol.StorageProfile{ID: "data", Name: "data", Project: "project", Driver: protocol.StorageDriverSSHFS, SSHFS: &protocol.SSHFSConfig{Host: "storage.example", Port: 22, User: "agent", RemotePath: "/srv/data", KnownHostsSecretRef: "known", PrivateKeySecretRef: "key", StrictHostKeyChecking: "yes"}}
	request := MountRequest{ID: "data", Target: "/data/agent", ReadOnly: true, Profile: &profile, PluginSecrets: map[string]map[string]string{"known": {"VALUE": "storage.example ssh-ed25519 public-key\n"}, "key": {"VALUE": "private-key\n"}}}
	if err := ValidateMount(request); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*MountRequest){
		func(r *MountRequest) { r.Target = "/data/../etc" },
		func(r *MountRequest) { r.MetaURL = "postgres://user:password@metadata.example/db" },
		func(r *MountRequest) { r.PluginSecrets["unexpected"] = map[string]string{"VALUE": "value"} },
		func(r *MountRequest) { r.PluginSecrets["key"] = map[string]string{"VALUE": "key", "EXTRA": "value"} },
		func(r *MountRequest) { r.Profile.SSHFS.StrictHostKeyChecking = "no" },
	} {
		copyProfile := profile
		copySSH := *profile.SSHFS
		copyProfile.SSHFS = &copySSH
		copyRequest := request
		copyRequest.Profile = &copyProfile
		copyRequest.PluginSecrets = map[string]map[string]string{}
		for ref, document := range request.PluginSecrets {
			copyRequest.PluginSecrets[ref] = map[string]string{"VALUE": document["VALUE"]}
		}
		mutate(&copyRequest)
		if err := ValidateMount(copyRequest); err == nil {
			t.Fatal("unsafe typed mount request accepted")
		}
	}
}

func TestStoragePluginBinaryValidationFailsClosed(t *testing.T) {
	for _, driver := range []string{"", "unknown", "../juicefs"} {
		if _, err := VerifyStoragePlugin(make([]byte, 128), driver, "arm64"); err == nil {
			t.Fatalf("invalid driver accepted: %q", driver)
		}
	}
	if _, err := VerifyStoragePlugin([]byte("not an executable image with enough bytes to fail closed during ELF parsing"), protocol.StorageDriverJuiceFS, "arm64"); err == nil {
		t.Fatal("non-ELF plugin accepted")
	}
	if ValidStoragePluginDriver("example") || !ValidStoragePluginDriver(protocol.StorageDriverOSSFS) {
		t.Fatal("driver validation mismatch")
	}
}
