//go:build !linux

package bds

import (
	"context"
	"errors"
	"io"
)

func AttachKernel(context.Context, *Volume, KernelConfig) (*Attachment, error) {
	return nil, errors.New("bds: kernel NBD requires Linux")
}

func LockIdleKernelSlot(int, uint64) (io.Closer, error) {
	return nil, errors.New("bds: kernel NBD requires Linux")
}
