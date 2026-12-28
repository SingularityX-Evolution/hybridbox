//go:build !windows && !hbx_client_only

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"os"

	"github.com/SingularityX-Evolution/hybridbox/internal/agent"
	"github.com/SingularityX-Evolution/hybridbox/internal/upgrader"
)

// No network listener or persisted process credentials. EOF on the private
// command pipe ends supervision through the normal agent shutdown path.
func (a *app) agentSupervisor(ctx context.Context, cancel context.CancelFunc, nonce string) (*agent.Supervisor, error) {
	digest, err := runningDigest()
	if err != nil {
		return nil, err
	}
	commands := make(chan agent.WatchCommand, 4)
	go func() {
		defer cancel()
		scan := bufio.NewScanner(a.in)
		for scan.Scan() {
			var cmd agent.WatchCommand
			if json.Unmarshal(scan.Bytes(), &cmd) != nil {
				return
			}
			select {
			case commands <- cmd:
			case <-ctx.Done():
				return
			}
		}
	}()
	var seq uint64
	enc := json.NewEncoder(a.out)
	return &agent.Supervisor{Trial: os.Getenv(agentTrial), Recovery: os.Getenv(agentRecovery) == "true", Commands: commands,
		Emit: func(c upgrader.AgentCycle, drained, released bool) error {
			at, err := upgrader.SystemClock()
			if err != nil {
				return err
			}
			seq++
			return enc.Encode(daemonBeat{Identity: upgrader.Identity{PID: os.Getpid(), Start: nonce, Digest: digest, Instance: c.Binding.InstanceID}, Sequence: seq, At: at, Drained: drained, Released: released, Agent: &c})
		}}, nil
}
