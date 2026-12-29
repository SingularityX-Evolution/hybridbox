//go:build !linux

package sbd

import (
	"context"
	"errors"
)

func AttachKernel(context.Context, *Volume, KernelConfig) (*Attachment, error) {
	return nil, errors.New("sbd: kernel NBD requires Linux")
}
