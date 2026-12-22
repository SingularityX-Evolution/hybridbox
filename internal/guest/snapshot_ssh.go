package guest

import (
	"context"
	"errors"
	"io"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/snapshot"
)

// ExportWorkspace streams /workspace from the guest over pinned SSH by invoking
// sbx-guest-helper snapshot-export without buffering through JSON stdin/stdout limits.
func (s *SSH) ExportWorkspace(ctx context.Context, emit func(protocol.SnapshotEntry, io.Reader) error) error {
	client, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer client.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stopCancel()

	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()

	stdout, err := session.StdoutPipe()
	if err != nil {
		return err
	}
	session.Stderr = io.Discard

	if err := session.Start("sudo -n -- " + HelperPath + " snapshot-export"); err != nil {
		return err
	}
	streamErr := snapshot.ReadFrameStream(ctx, stdout, snapshot.DefaultTreeLimits(), emit)
	if streamErr != nil {
		_ = session.Close()
		_ = session.Wait()
		return streamErr
	}
	if err := session.Wait(); err != nil {
		return errors.New("guest snapshot export failed")
	}
	return nil
}

// ImportWorkspace streams canonical workspace entries into the guest over pinned
// SSH via sbx-guest-helper snapshot-import, always closing every reader opened.
func (s *SSH) ImportWorkspace(ctx context.Context, entries []protocol.SnapshotEntry, open func(protocol.SnapshotEntry) (io.ReadCloser, error)) error {
	client, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer client.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stopCancel()

	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()

	stdin, err := session.StdinPipe()
	if err != nil {
		return err
	}
	session.Stdout = io.Discard
	session.Stderr = io.Discard

	if err := session.Start("sudo -n -- " + HelperPath + " snapshot-import"); err != nil {
		_ = stdin.Close()
		return err
	}
	writeErr := snapshot.WriteFrameStream(ctx, stdin, entries, open)
	closeErr := stdin.Close()
	waitErr := session.Wait()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	if waitErr != nil {
		return errors.New("guest snapshot import failed")
	}
	return nil
}
