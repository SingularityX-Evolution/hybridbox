package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Exercise the workflow shell itself without contacting GitHub.
func TestReleaseClassification(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	data, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	step := func(name string) string {
		_, after, ok := strings.Cut(string(data), "- name: "+name)
		body, _, _ := strings.Cut(after, "\n      - ")
		_, script, found := strings.Cut(body, "run: |\n")
		if !ok || !found {
			t.Fatalf("missing workflow step %q", name)
		}
		return script
	}
	script := "curl() { echo \"$STATUS\"; }\ngh() { echo \"$@\"; }\n" +
		step("Validate strict SemVer") + "\n" + step("Publish or update")
	for _, tag := range []string{"v0.2.0", "v0.2.0-alpha", "v0.2.0-beta.1", "v0.2.0-rc.2", "v0.2.0-01"} {
		for _, status := range []string{"200", "404", "500"} {
			cmd := exec.Command(bash, "-e", "-c", script)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "STATUS=" + status, "RELEASE_TAG=" + tag}
			out, err := cmd.Output()
			if status == "500" || tag == "v0.2.0-01" {
				if err == nil || len(out) != 0 {
					t.Fatalf("published %s on %s: %s", tag, status, out)
				}
				continue
			}
			flags := "--prerelease --latest=false"
			if tag == "v0.2.0" {
				flags = "--prerelease=false --latest"
			}
			action := "create"
			if status == "200" {
				action = "edit"
			}
			if err != nil || !strings.Contains(string(out), "release "+action+" "+tag+" ") || !strings.HasSuffix(strings.TrimSpace(string(out)), flags) {
				t.Fatalf("%s on %s: %s (%v)", tag, status, out, err)
			}
		}
	}
}
