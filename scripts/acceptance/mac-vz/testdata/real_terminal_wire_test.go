package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// The observer's own deadline trails the grant. EOF can therefore establish
// server-side teardown, including the absence of a late exit protocol frame.
func TestPrivateMacVZTerminalWireExpiry(t *testing.T) {
	cfgPath, box := os.Getenv("SBX_VZ_CLIENT"), os.Getenv("SBX_VZ_SANDBOX")
	if cfgPath == "" || box == "" {
		t.Fatal("an explicitly configured private test client and sandbox are required")
	}
	cfg, err := client.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	tc := NewClient("")
	defer tc.Close()
	req := protocol.ConnectionRequest{SandboxID: box, Action: "exec", SourcePeerKey: tc.PeerKey()}
	var connection protocol.Connection
	if err := c.Do(ctx, "POST", "/v1/connections", req, &connection, ""); err != nil {
		t.Fatal(err)
	}
	grant, err := terminalGrant(connection.Grant, time.Now())
	if err != nil || grant.ExpiresAt.Sub(grant.IssuedAt) != 5*time.Minute {
		t.Fatalf("expected default five-minute signed lease: %v", err)
	}
	tc.SetAddress(connection.Address)
	dimensions := protocol.TerminalRequest{Cols: 80, Rows: 24}
	conn, err := tc.open(ctx, protocol.ConnectHeader{Grant: connection.Grant, Terminal: &dimensions})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var accepted response
	if err := readFrame(conn, &accepted); err != nil || !accepted.OK || !accepted.TerminalRenewal {
		t.Fatalf("real terminal setup failed: %v", err)
	}
	if err := conn.SetDeadline(grant.ExpiresAt.Add(12 * time.Second)); err != nil {
		t.Fatal(err)
	}
	t.Logf("real grant %s for sandbox %s expires %s; observer deadline 12s later", grant.ID, box, grant.ExpiresAt.Format(time.RFC3339Nano))
	type sample struct {
		at    time.Time
		frame protocol.TerminalMessage
		err   error
	}
	samples := make(chan sample, 64)
	go func() {
		for {
			var frame protocol.TerminalMessage
			err := readTerminalFrame(conn, &frame)
			select {
			case samples <- sample{at: time.Now(), frame: frame, err: err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	send := func(command string) {
		t.Helper()
		if err := writeFrame(conn, protocol.TerminalMessage{Type: "input", Data: []byte(command + "\n")}); err != nil {
			t.Fatal(err)
		}
	}
	ping := func(n int) {
		send(fmt.Sprintf("printf 'VZ_%%s:%%s:%%s\\n' WIRE \"$$\" %d", n))
	}
	ping(0)
	probeTick := time.NewTicker(10 * time.Second)
	defer probeTick.Stop()
	scheduleLate := time.NewTimer(time.Until(grant.ExpiresAt.Add(-6 * time.Second)))
	defer scheduleLate.Stop()
	const lateMarker = "VZ_LATE_VISIBLE"
	needle := regexp.MustCompile(`VZ_WIRE:([0-9]+):([0-9]+)\r?\n`)
	var output, pid string
	inputs, replies, lateFrames := 1, 0, 0
	lateSent := false
	for {
		select {
		case <-ctx.Done():
			t.Fatal("observer context ended before wire EOF")
		case <-scheduleLate.C:
			send("sleep 15; printf 'VZ_%s_%s\\n' LATE VISIBLE")
			lateSent = true
			probeTick.Stop()
		case <-probeTick.C:
			if !lateSent && time.Until(grant.ExpiresAt) > 8*time.Second {
				ping(inputs)
				inputs++
			}
		case got := <-samples:
			if got.err != nil {
				var dead net.Error
				if !errors.Is(got.err, io.EOF) || errors.As(got.err, &dead) && dead.Timeout() {
					t.Fatalf("expected server EOF, got %v", got.err)
				}
				offset := got.at.Sub(grant.ExpiresAt)
				if offset < -time.Second || offset > 5*time.Second || !lateSent || replies < 25 || lateFrames != 0 {
					t.Fatalf("offset=%s, probes=%d/%d, lateFrames=%d, delayedGuestWrite=%t", offset, replies, inputs, lateFrames, lateSent)
				}
				t.Logf("server EOF %s from expiry, shell PID %s, activity replies %d/%d, zero late wire frames including exit", offset, pid, replies, inputs)
				return
			}
			if !got.at.Before(grant.ExpiresAt) {
				lateFrames++
			}
			if got.frame.Type == "exit" {
				t.Fatalf("unexpected server exit frame at %s from expiry", got.at.Sub(grant.ExpiresAt))
			}
			if got.frame.Type == "output" {
				output += string(got.frame.Data)
				if len(output) > 8192 {
					output = output[len(output)-8192:]
				}
				if match := needle.FindStringSubmatchIndex(output); match != nil {
					current := output[match[2]:match[3]]
					if pid != "" && pid != current {
						t.Fatal("guest shell identity changed")
					}
					pid = current
					output = output[match[1]:]
					replies++
				}
				if regexp.MustCompile(lateMarker).MatchString(output) {
					t.Fatal("delayed guest output escaped after the grant deadline")
				}
			}
		}
	}
}
