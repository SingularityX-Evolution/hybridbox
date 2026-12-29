//go:build !linux

package bds

import (
	"context"
	"errors"
)

func AttachKernel(context.Context, *Volume, KernelConfig) (*Attachment, error) {
	return nil, errors.New("bds: kernel NBD requires Linux")
}
