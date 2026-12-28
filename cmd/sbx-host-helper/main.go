// sbx-host-helper is a deliberately narrow sudo boundary. Install its binary and
// /etc/hybridbox/host-helper.json root-owned. Do not grant arbitrary flags.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/SingularityX-Evolution/hybridbox/internal/component"
	"github.com/SingularityX-Evolution/hybridbox/internal/runtime/firecracker"
	"io"
	"os"
	"time"
)

var version = "dev"

func main() {
	_ = os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "host helper accepts JSON stdin only")
		os.Exit(2)
	}
	path := "/etc/hybridbox/host-helper.json"
	if e := firecracker.SecurePath(path); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	b, e := os.ReadFile(path)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	var cfg firecracker.HostConfig
	if e = json.Unmarshal(b, &cfg); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	var q firecracker.Request
	d := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20))
	d.DisallowUnknownFields()
	if e = d.Decode(&q); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	var trailing any
	if e = d.Decode(&trailing); e != io.EOF {
		fmt.Fprintln(os.Stderr, "unexpected trailing request data")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	r := (&firecracker.Helper{Config: cfg}).Handle(ctx, q)
	if q.Action == "probe" && r.Error == "" {
		r.Build = component.RuntimeBuild(version, "probe")
		r.ArtifactSHA256 = component.PinExecutable()()
		// Invalid local preferences disable privileged updates without
		// changing VM operations or inheriting the agent's setting.
		r.RootUpdateMode, _ = component.LocalMode(cfg.RootUpdateMode, false, true)
	}
	if e = json.NewEncoder(os.Stdout).Encode(r); e != nil {
		os.Exit(1)
	}
}
