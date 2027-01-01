package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func (c *Client) CreateVolume(ctx context.Context, req protocol.VolumeCreateRequest) (v protocol.Volume, err error) {
	if !req.Valid() {
		return v, errors.New("invalid volume name, size or durability")
	}
	err = c.Do(ctx, http.MethodPost, "/v1/volumes", req, &v, "")
	if err == nil && v.Durability.Normalized() != req.Durability.Normalized() {
		err = errors.New("volume durability differs from the requested mode")
	}
	return
}

func (c *Client) ListVolumes(ctx context.Context) ([]protocol.Volume, error) {
	var out []protocol.Volume
	err := c.Do(ctx, http.MethodGet, "/v1/volumes", nil, &out, "")
	return out, err
}

func (c *Client) volume(ctx context.Context, method, id, action string, body any) (protocol.Volume, error) {
	var v protocol.Volume
	if !protocol.ValidVolumeID(id) {
		return v, errors.New("invalid volume ID")
	}
	err := c.Do(ctx, method, "/v1/volumes/"+url.PathEscape(id)+action, body, &v, "")
	return v, err
}

func (c *Client) GetVolume(ctx context.Context, id string) (protocol.Volume, error) {
	return c.volume(ctx, http.MethodGet, id, "", nil)
}

func (c *Client) DeleteVolume(ctx context.Context, id string) (protocol.Volume, error) {
	return c.volume(ctx, http.MethodDelete, id, "", nil)
}

func (c *Client) RecoverVolumeFence(ctx context.Context, id string, epoch uint64) (protocol.Volume, error) {
	if epoch == 0 {
		return protocol.Volume{}, errors.New("a positive writer epoch is required")
	}
	return c.volume(ctx, http.MethodPost, id, "/recover-fence", protocol.VolumeRecovery{WriterEpoch: epoch})
}
