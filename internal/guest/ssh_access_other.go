//go:build !linux

package guest

import (
	"context"
	"errors"
	"io"
)

func ServeSSH(context.Context, io.Reader, io.Writer) error {
	return errors.New("SSH helper requires Linux")
}

func applySSHKeys(Request) Reply { return Reply{Error: "SSH projection requires Linux"} }
