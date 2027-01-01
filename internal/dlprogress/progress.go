// Package dlprogress reports streaming downloads on terminals and in logs.
package dlprogress

import (
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"
)

const (
	mib      = 1024 * 1024
	refresh  = 200 * time.Millisecond
	interval = 3 * time.Second
)

type Mode int

const (
	ModeOff Mode = iota
	ModeTTY
	ModeLine
)

type Locale int

const (
	LocaleEN Locale = iota
	LocaleZH
)

// DetectMode treats a nil writer as an explicit request for no local output.
func DetectMode(w io.Writer) Mode {
	if w == nil {
		return ModeOff
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("HBX_PROGRESS"))) {
	case "off", "0", "false":
		return ModeOff
	case "tty", "bar", "1", "true":
		return ModeTTY
	case "line", "plain":
		return ModeLine
	}
	if f, ok := w.(*os.File); ok && os.Getenv("TERM") != "dumb" {
		if st, err := f.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
			return ModeTTY
		}
	}
	return ModeLine
}

type Options struct {
	Label                     string
	Locale                    Locale
	InitialOffset, TotalBytes int64
	OnStatus                  func(Snapshot)
}

type Snapshot struct {
	CurrentOffset, TotalBytes int64
	BytesPerSecond, Percent   float64
	Elapsed                   time.Duration
}

func clock(seconds float64) string {
	if seconds > 99*3600 {
		return ">99h"
	}
	s := int(math.Ceil(max(0, seconds)))
	if s >= 3600 {
		return fmt.Sprintf("%dh%02dm%02ds", s/3600, s/60%60, s%60)
	}
	return fmt.Sprintf("%02d:%02d", s/60, s%60)
}

func (s Snapshot) StringFor(locale Locale) string {
	eta, elapsed := "ETA", "elapsed"
	if locale == LocaleZH {
		eta, elapsed = "预计剩余", "已用时"
	}
	speed := "-- MiB/s"
	if s.BytesPerSecond >= mib {
		speed = fmt.Sprintf("%.1f MiB/s", s.BytesPerSecond/mib)
	} else if s.BytesPerSecond > 0 {
		speed = fmt.Sprintf("%.1f KiB/s", s.BytesPerSecond/1024)
	}
	done := float64(s.CurrentOffset) / mib
	if s.TotalBytes <= 0 {
		size := fmt.Sprintf("%.1f MiB", done)
		if done < 1 {
			size = fmt.Sprintf("%.1f KiB", float64(s.CurrentOffset)/1024)
		}
		return fmt.Sprintf("%s, %s, %s %s", size, speed, elapsed, clock(math.Floor(s.Elapsed.Seconds())))
	}
	left := "--:--"
	if s.CurrentOffset >= s.TotalBytes {
		left = "00:00"
	} else if s.Elapsed >= 400*time.Millisecond && s.BytesPerSecond > 0 {
		left = clock(float64(s.TotalBytes-s.CurrentOffset) / s.BytesPerSecond)
	}
	return fmt.Sprintf("%.1f%%  %.1f / %.1f MiB  %s  %s %s", s.Percent, done, float64(s.TotalBytes)/mib, speed, eta, left)
}

type sample struct {
	at    time.Time
	bytes int64
}

// Progress is owned by the transfer goroutine. Start a fresh one for each
// HTTP response, after deciding whether the server honored the Range.
type Progress struct {
	opts                         Options
	out                          io.Writer
	mode                         Mode
	start, lastFrame, lastStatus time.Time
	samples                      []sample
	current                      int64
	milestone, width             int
	closed                       bool
}

func New(out io.Writer, opts Options) *Progress {
	now := time.Now()
	p := &Progress{opts: opts, out: out, mode: DetectMode(out), start: now, current: opts.InitialOffset,
		lastFrame: now, lastStatus: now}
	p.update(now, false)
	return p
}

// Write lets io.MultiWriter count bytes only after the destination accepted them.
func (p *Progress) Write(b []byte) (int, error) {
	p.Add(len(b))
	return len(b), nil
}

func (p *Progress) Add(n int) {
	p.current += int64(n)
	if p.mode == ModeOff && p.opts.OnStatus == nil {
		return
	}
	p.update(time.Now(), false)
}

func (p *Progress) update(now time.Time, final bool) {
	if p.closed {
		return
	}
	first := len(p.samples) == 0
	elapsed := now.Sub(p.start)
	session := p.current - p.opts.InitialOffset
	total := p.opts.TotalBytes
	if !first && !final && (now.Sub(p.samples[len(p.samples)-1].at) < refresh || total > 0 && p.current >= total) {
		return
	}

	// Keep the sample immediately before the window for sparse connections.
	for len(p.samples) > 1 && now.Sub(p.samples[1].at) >= 4*time.Second {
		p.samples = p.samples[1:]
	}
	p.samples = append(p.samples, sample{now, session})
	base := p.samples[0]
	s := Snapshot{CurrentOffset: p.current, TotalBytes: total, Elapsed: elapsed}
	if elapsed >= 300*time.Millisecond && session > 0 && now.After(base.at) {
		s.BytesPerSecond = float64(session-base.bytes) / now.Sub(base.at).Seconds()
	}
	if total > 0 {
		s.Percent = min(100, max(0, 100*float64(p.current)/float64(total)))
		if p.current < total {
			s.Percent = min(99.9, s.Percent)
		}
	}
	if p.opts.OnStatus != nil && (first || final || now.Sub(p.lastStatus) >= interval) {
		p.opts.OnStatus(s)
		p.lastStatus = now
	}
	if final {
		p.closed = true
	}
	p.render(s, now, final)
}

func (p *Progress) render(s Snapshot, now time.Time, final bool) {
	switch p.mode {
	case ModeLine:
		since := now.Sub(p.lastFrame)
		step := int(s.Percent / 10)
		if !final && (since < time.Second || step <= p.milestone && since < interval) {
			if s.Elapsed == 0 {
				p.milestone = step
			}
			return
		}
		p.milestone = step
		fmt.Fprintln(p.out, strings.TrimSpace(p.opts.Label+" "+s.StringFor(p.opts.Locale)))
	case ModeTTY:
		bar := ""
		if s.TotalBytes > 0 {
			filled := int(s.Percent / 5)
			bar = "[" + strings.Repeat("#", filled) + strings.Repeat("-", 20-filled) + "] "
		}
		line := strings.TrimSpace(p.opts.Label + " " + bar + s.StringFor(p.opts.Locale))
		// The label and locale are constant, so only ASCII columns can shrink.
		pad := strings.Repeat(" ", max(0, p.width-len(line)))
		p.width = len(line)
		fmt.Fprint(p.out, "\r", line, pad)
		if final {
			fmt.Fprintln(p.out)
		}
	}
	p.lastFrame = now
}

func (p *Progress) Finish() { p.update(time.Now(), true) }
func (p *Progress) Abort() {
	if !p.closed && p.width > 0 {
		fmt.Fprintln(p.out)
	}
	p.closed = true
}

type idleReader struct {
	body     io.ReadCloser
	cancel   func()
	timeout  time.Duration
	deadline time.Time
	timer    *time.Timer
	stalled  chan struct{}
	err      error
}

// NewIdleTimeoutReader counts only time spent waiting for response bytes.
// Disk writes, status reporting and deliberate rate limiting do not count.
// The caller still owns the body and must close it.
func NewIdleTimeoutReader(body io.ReadCloser, cancel func(), timeout time.Duration) io.Reader {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	return &idleReader{body: body, cancel: cancel, timeout: timeout, stalled: make(chan struct{})}
}

func (r *idleReader) Read(b []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if r.deadline.IsZero() {
		r.deadline = time.Now().Add(r.timeout)
	}
	if r.timer == nil {
		r.timer = time.AfterFunc(time.Until(r.deadline), func() {
			r.cancel()
			r.body.Close()
			close(r.stalled)
		})
	} else {
		r.timer.Reset(time.Until(r.deadline))
	}
	n, err := r.body.Read(b)
	if !r.timer.Stop() {
		<-r.stalled
		r.err = fmt.Errorf("download stalled for %gs without receiving data", r.timeout.Seconds())
		return n, r.err
	}
	if n > 0 {
		r.deadline = time.Time{}
	}
	return n, err
}
