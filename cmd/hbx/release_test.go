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

// Exercise the workflow's remote flag check with an exact release ID. No
// GitHub credentials or live releases are needed for these cases.
func TestReleaseLatestVerification(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("requires python3")
	}
	data, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(data), "release = json.loads(proc.stdout)\n")
	check, _, end := strings.Cut(after, "remote_assets = {")
	if !ok || !end {
		t.Fatal("remote release classification check missing")
	}
	const fixture = `
import json, subprocess, sys, textwrap
from unittest.mock import patch
check = textwrap.dedent(sys.stdin.read())
for tag, pre, latest, valid in [
    ("v1.0.0", False, True, True),
    ("v1.0.0-rc.1", True, False, True),
    ("v1.0.0-rc.1", True, True, False),
    ("v1.0.0-rc.1", True, None, False),
    ("v1.0.0-rc.1", False, False, False),
]:
    release = {"id": "release-id", "isPrerelease": pre}
    result = json.dumps({"data": {"node": {"isLatest": latest}}})
    with patch.object(subprocess, "check_output", return_value=result) as gh:
        try:
            exec(check)
        except SystemExit:
            assert not valid, tag
        else:
            assert valid, (tag, latest)
        if pre:
            gh.assert_called_once()
            args = gh.call_args[0][0]
            assert args[:3] == ["gh", "api", "graphql"] and "id=release-id" in args
            assert any("isLatest" in arg for arg in args)
        else:
            gh.assert_not_called()
`
	cmd := exec.Command(python, "-I", "-c", fixture)
	cmd.Stdin = strings.NewReader(check)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("remote classification: %v\n%s", err, out)
	}
}
