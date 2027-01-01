package dlprogress

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestModes(t *testing.T) {
	var out bytes.Buffer
	for env, want := range map[string]Mode{"": ModeLine, "plain": ModeLine, "line": ModeLine, "tty": ModeTTY, "bar": ModeTTY, "true": ModeTTY, "1": ModeTTY, "0": ModeOff, "false": ModeOff, "off": ModeOff} {
		t.Setenv("HBX_PROGRESS", env)
		if got := DetectMode(&out); got != want || DetectMode(nil) != ModeOff {
			t.Fatalf("%s: %v", env, got)
		}
	}
	t.Setenv("HBX_PROGRESS", "")
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	t.Setenv("TERM", "dumb")
	if DetectMode(f) != ModeLine {
		t.Fatal("dumb terminal")
	}
	t.Setenv("TERM", "xterm")
	if st, err := f.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 && DetectMode(f) != ModeTTY {
		t.Fatal("character device")
	}
}

func TestTTYResumeSpeedAndWindow(t *testing.T) {
	t.Setenv("HBX_PROGRESS", "bar")
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		p := New(&out, Options{Label: "Downloading", InitialOffset: 500 * mib, TotalBytes: 1000 * mib})
		if !strings.Contains(out.String(), "\rDownloading [##########----------] 50.0%  500.0 / 1000.0 MiB  -- MiB/s  ETA --:--") {
			t.Fatal(out.String())
		}
		time.Sleep(100 * time.Millisecond)
		p.Add(mib)
		if strings.Count(out.String(), "\r") != 1 {
			t.Fatal("rendered too soon")
		}
		time.Sleep(200 * time.Millisecond)
		p.Add(2 * mib)
		if !strings.HasSuffix(out.String(), "10.0 MiB/s  ETA --:--") {
			t.Fatal(out.String())
		}
		time.Sleep(700 * time.Millisecond)
		p.Add(7 * mib)
		if !strings.HasSuffix(out.String(), "10.0 MiB/s  ETA 00:49") {
			t.Fatal(out.String())
		}
		for range 4 {
			time.Sleep(time.Second)
			p.Add(mib)
		}
		if !strings.HasSuffix(strings.TrimSpace(out.String()), "1.0 MiB/s  ETA 08:06") {
			t.Fatal(out.String())
		}
		p.Add(486 * mib)
		p.Finish()
		p.Abort()
		if !strings.Contains(out.String(), "[####################] 100.0%") || !strings.HasSuffix(out.String(), "ETA 00:00\n") {
			t.Fatal(out.String())
		}
	})
}

func TestTTYClearAndAbort(t *testing.T) {
	t.Setenv("HBX_PROGRESS", "1")
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		p := New(&out, Options{TotalBytes: 10 * mib})
		time.Sleep(time.Second)
		p.Add(1023 * 1024)
		time.Sleep(time.Second)
		p.Add(2 * mib)
		p.Abort()
		p.Abort()
		frames := strings.Split(out.String(), "\r")
		if len(frames) != 4 || !strings.HasSuffix(frames[3], " \n") || len(frames[3]) != len(frames[2])+1 {
			t.Fatalf("%q", frames)
		}
	})
}

func TestLineMilestonesAndFastFinish(t *testing.T) {
	t.Setenv("HBX_PROGRESS", "line")
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		p := New(&out, Options{TotalBytes: 100})
		time.Sleep(400 * time.Millisecond)
		p.Add(100)
		p.Finish()
		if strings.Count(out.String(), "\n") != 1 || !strings.Contains(out.String(), "100.0%") {
			t.Fatal(out.String())
		}
		out.Reset()
		p = New(&out, Options{TotalBytes: 100, Locale: LocaleZH})
		for _, n := range []int{10, 10, 10, 1, 1, 1, 1, 1, 1} {
			time.Sleep(500 * time.Millisecond)
			p.Add(n)
		}
		p.Add(64)
		p.Finish()
		log := out.String()
		if strings.ContainsAny(log, "\r\x1b") || strings.Count(log, "\n") != 3 || !strings.Contains(log, "20.0%") || !strings.Contains(log, "31.0%") || !strings.HasSuffix(log, "预计剩余 00:00\n") {
			t.Fatalf("%q", log)
		}
	})
}

func TestUnknownLength(t *testing.T) {
	t.Setenv("HBX_PROGRESS", "plain")
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		p := New(&out, Options{TotalBytes: -1})
		time.Sleep(3 * time.Second)
		p.Write(make([]byte, 3072))
		time.Sleep(5 * time.Second)
		p.Add(5 * 1024)
		p.Finish()
		log := out.String()
		if !strings.Contains(log, "3.0 KiB, 1.0 KiB/s, elapsed 00:03") || !strings.Contains(log, "elapsed 00:08") || strings.ContainsAny(log, "%\r") || strings.Contains(log, "ETA") {
			t.Fatal(log)
		}
		if got := (Snapshot{Elapsed: 8 * time.Second}).StringFor(LocaleZH); !strings.Contains(got, "已用时 00:08") {
			t.Fatal(got)
		}
	})
}

func TestOffStillReportsStatus(t *testing.T) {
	t.Setenv("HBX_PROGRESS", "off")
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		var statuses []Snapshot
		p := New(&out, Options{InitialOffset: 50 * mib, TotalBytes: 57 * mib, OnStatus: func(s Snapshot) { statuses = append(statuses, s) }})
		for range 7 {
			time.Sleep(time.Second)
			p.Add(mib)
		}
		p.Finish()
		p.Finish()
		if out.Len() != 0 || len(statuses) != 4 || statuses[0].Elapsed != 0 || statuses[1].Elapsed != 3*time.Second || statuses[1].BytesPerSecond != mib || statuses[2].Elapsed != 6*time.Second || statuses[3].Percent != 100 {
			t.Fatalf("%q %+v", out.String(), statuses)
		}
	})
}

func TestClock(t *testing.T) {
	for sec, want := range map[float64]string{-1: "00:00", 0.1: "00:01", 3599: "59:59", 3600: "1h00m00s", 3661: "1h01m01s", 99 * 3600: "99h00m00s", 99*3600 + 1: ">99h"} {
		if got := clock(sec); got != want {
			t.Fatalf("%v: %s", sec, got)
		}
	}
}

func TestIdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		r, w := io.Pipe()
		defer w.Close()
		body := NewIdleTimeoutReader(r, cancel, 0)
		go func() {
			for range 3 {
				time.Sleep(45 * time.Second)
				if _, err := w.Write([]byte{1}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
		start := time.Now()
		n, err := io.Copy(io.Discard, body)
		if n != 3 || err == nil || !strings.Contains(err.Error(), "stalled for 60s") || ctx.Err() != context.Canceled || time.Since(start) != 195*time.Second {
			t.Fatalf("%d %v %v", n, err, ctx.Err())
		}
	})
}
