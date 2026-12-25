package onboarding

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

const maxDownloadRetries = 6

type downloadOptions struct {
	idle, backoff time.Duration
	out           io.Writer
}

type transfer struct {
	downloadOptions
	artifact      Artifact
	file          *os.File
	offset        int64
	started, last time.Time
	lastPercent   int64
}

func download(ctx context.Context, c *http.Client, a Artifact, dest string, minFree int, out io.Writer) error {
	opts := downloadOptions{idle: 60 * time.Second, backoff: time.Second, out: out}
	return opts.download(ctx, c, a, dest, minFree)
}

func (o downloadOptions) download(ctx context.Context, c *http.Client, a Artifact, dest string, minFree int) error {
	if matchesFile(dest, a) {
		return nil
	}
	if st, err := os.Lstat(dest); err == nil && !st.Mode().IsRegular() {
		return errors.New("component path is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := checkSpace(filepath.Dir(dest), a.Size, minFree); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(dest), ".download-*.part")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	d := transfer{downloadOptions: o, artifact: a, file: f, started: time.Now()}
	cleanRetry := false
	for retries := 0; ; {
		if err := ctx.Err(); err != nil {
			return err
		}
		retry, err := d.attempt(ctx, c)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if !retry || retries >= maxDownloadRetries {
				return fmt.Errorf("download %s: %w", a.Name, err)
			}
			delay := min(o.backoff<<retries, 15*time.Second)
			retries++
			progress(o.out, "  %s 下载中断（%v），%v 后从 %d 字节处续传（%d/%d）", a.Name, err, delay, d.offset, retries, maxDownloadRetries)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
			continue
		}

		// Always hash the entire staged file, including bytes from earlier
		// connections. Never publish a partial file or trust a server digest.
		if _, err = f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		if err != nil {
			return err
		}
		if n == a.Size && hex.EncodeToString(h.Sum(nil)) == a.SHA256 {
			break
		}
		if cleanRetry {
			return fmt.Errorf("%s failed size or SHA256 verification", a.Name)
		}
		cleanRetry = true
		progress(o.out, "  %s SHA256 校验失败，清空后重新下载一次", a.Name)
		if err = d.reset(); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if a.Name == "hbx" || a.Name == "guest-helper" {
		if err = f.Chmod(0700); err != nil {
			return err
		}
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), dest); err != nil {
		return err
	}
	d.progress(true)
	return nil
}

func (d *transfer) reset() error {
	if err := d.file.Truncate(0); err != nil {
		return err
	}
	if _, err := d.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	d.offset, d.lastPercent = 0, 0
	d.started, d.last = time.Now(), time.Time{}
	return nil
}

var contentRange = regexp.MustCompile(`^bytes ([0-9]+)-([0-9]+)/([0-9]+)$`)

func rangeSize(header string, offset, size int64) (int64, error) {
	m := contentRange.FindStringSubmatch(header)
	if m != nil {
		start, e1 := strconv.ParseInt(m[1], 10, 64)
		end, e2 := strconv.ParseInt(m[2], 10, 64)
		total, e3 := strconv.ParseInt(m[3], 10, 64)
		if e1 == nil && e2 == nil && e3 == nil && start == offset && end >= start && end < size && total == size {
			return end - start + 1, nil
		}
	}
	return 0, errors.New("invalid Content-Range")
}

// attempt returns true only for failures which can benefit from retry.
// Never surface a request URL, response body or arbitrary transport message.
func (d *transfer) attempt(parent context.Context, c *http.Client) (bool, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	a := d.artifact
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return false, errors.New("invalid component URL")
	}
	req.Header.Set("Accept-Encoding", "identity")
	if d.offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", d.offset))
	}
	resp, err := c.Do(req)
	if err != nil {
		return true, errors.New("network request failed")
	}
	defer resp.Body.Close()

	remaining := a.Size
	switch resp.StatusCode {
	case http.StatusOK:
		if d.offset > 0 {
			if err := d.reset(); err != nil {
				return false, err
			}
		}
	case http.StatusPartialContent:
		if len(resp.Header.Values("Content-Range")) != 1 {
			return false, errors.New("expected one Content-Range")
		}
		remaining, err = rangeSize(resp.Header.Get("Content-Range"), d.offset, a.Size)
		if err != nil {
			return false, err
		}
	case http.StatusRequestedRangeNotSatisfiable:
		if d.offset == a.Size {
			return false, nil
		}
		if err := d.reset(); err != nil {
			return false, err
		}
		return true, errors.New("HTTP 416")
	default:
		return resp.StatusCode >= 500 || resp.StatusCode == 408 || resp.StatusCode == 429, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > remaining {
		return false, errors.New("unexpected content length")
	}

	// Cancel just this request if a body read stalls. A fresh request can
	// resume at the last successful disk write, even over HTTP/2.
	timer := time.AfterFunc(d.idle, cancel)
	defer timer.Stop()
	reader := io.LimitReader(resp.Body, remaining+1)
	buf := make([]byte, 32<<10)
	for {
		n, readErr := reader.Read(buf)
		if n > 0 {
			timer.Reset(d.idle)
			if int64(n) > remaining {
				return false, errors.New("component exceeded expected size")
			}
			if _, err := d.file.Write(buf[:n]); err != nil {
				return false, err
			}
			d.offset += int64(n)
			remaining -= int64(n)
			d.progress(false)
		}
		if readErr != nil {
			if ctx.Err() != nil {
				return true, errors.New("download read idle timeout")
			}
			if readErr == io.EOF && remaining == 0 && d.offset == a.Size {
				return false, nil
			}
			return true, errors.New("incomplete response")
		}
	}
}

func (d *transfer) progress(complete bool) {
	const mib = 1 << 20
	if d.out == nil || d.artifact.Size < 4*mib {
		return
	}
	now := time.Now()
	percent := 100 * d.offset / d.artifact.Size
	// Reserve 100% for the verified atomic rename. While a transfer is
	// advancing slowly, avoid printing repeated lines for the same percent.
	if !complete {
		if percent == 100 || percent == d.lastPercent && now.Sub(d.last) < 15*time.Second {
			return
		}
		if now.Sub(d.last) < 2*time.Second && percent/10 == d.lastPercent/10 {
			return
		}
	}
	d.last, d.lastPercent = now, percent
	received := float64(d.offset) / mib
	progress(d.out, "  下载 %s：%.1f / %.1f MiB (%d%%, %.1f MiB/s)", d.artifact.Name, received, float64(d.artifact.Size)/mib, percent, received/max(now.Sub(d.started).Seconds(), 0.001))
}
