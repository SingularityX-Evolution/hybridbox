package client

import (
	"context"
	"errors"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (c *Client) CreateSandbox(ctx context.Context, b protocol.CreateSandboxRequest, key string) (protocol.CreateSandboxResponse, error) {
	var out protocol.CreateSandboxResponse
	err := c.Do(ctx, "POST", "/v1/sandboxes", b, &out, key)
	return out, err
}

func (c *Client) sandboxLease(ctx context.Context, id, action string, req *protocol.LeaseRequest) (protocol.Sandbox, error) {
	var out protocol.Sandbox
	if !protocol.ValidID(id) {
		return out, errors.New("invalid sandbox ID")
	}
	path := "/v1/sandboxes/" + id + "/lease"
	var err error
	if req == nil {
		err = c.Do(ctx, "GET", path, nil, &out, "")
	} else {
		err = c.Do(ctx, "POST", path+"/"+action, req, &out, "")
	}
	return out, err
}

func (c *Client) SandboxLease(ctx context.Context, id string) (protocol.Sandbox, error) {
	return c.sandboxLease(ctx, id, "", nil)
}

func (c *Client) RenewSandboxLease(ctx context.Context, id string, req protocol.LeaseRequest) (protocol.Sandbox, error) {
	return c.sandboxLease(ctx, id, "renew", &req)
}

func (c *Client) ReleaseSandboxLease(ctx context.Context, id string, req protocol.LeaseRequest) (protocol.Sandbox, error) {
	return c.sandboxLease(ctx, id, "release", &req)
}
