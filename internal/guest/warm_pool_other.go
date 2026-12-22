//go:build !linux

package guest

import "context"

func claimWarmVM(context.Context, Request) Reply { return Reply{Error: "warm claim requires Linux"} }
