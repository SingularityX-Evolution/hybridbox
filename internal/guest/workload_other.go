//go:build !linux

package guest

import "context"

func handleWorkload(context.Context, Request) Reply {
	return Reply{Error: "guest workload management requires Linux"}
}
