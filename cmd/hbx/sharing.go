package main

import (
	"context"
	"encoding/json"
	"strings"
)

// Sharing uses the caller's existing identity; member subjects stay in JSON
// rather than URL paths because OIDC subjects may contain slashes.
func (a *app) sharing(ctx context.Context, command string, args []string) error {
	method, path := "GET", "/v1/members"
	var body map[string]string
	var name string
	if command == "members" {
		fs := a.flags("members")
		if err := parse(fs, args); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return usageError("members takes no arguments")
		}
	} else {
		if len(args) == 0 || (args[0] != "list" && args[0] != "set" && args[0] != "revoke") {
			return usageError("share requires list, set or revoke")
		}
		action := args[0]
		fs := a.flags("share " + action)
		member := fs.String("member", "", "active project member's exact subject")
		permission := fs.String("permission", "", "view, use or manage")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return usageError("share requires one sandbox name or ID")
		}
		name = fs.Arg(0)
		switch action {
		case "list":
			if *member != "" || *permission != "" {
				return usageError("share list does not accept member or permission")
			}
		case "set", "revoke":
			if strings.TrimSpace(*member) == "" {
				return usageError("share set/revoke requires --member")
			}
			if action == "set" && *permission != "view" && *permission != "use" && *permission != "manage" {
				return usageError("share set requires --permission view, use or manage")
			}
			if action == "revoke" && *permission != "" {
				return usageError("share revoke does not accept --permission")
			}
			method = "POST"
			body = map[string]string{"subject": *member}
			if action == "set" {
				body["permission"] = *permission
			}
		}
		path = "/shares"
		if action == "revoke" {
			path += "/revoke"
		}
	}
	c, _, err := a.open()
	if err != nil {
		return err
	}
	defer c.Close()
	if command == "share" {
		sandbox, err := resolveSandbox(ctx, c, name)
		if err != nil {
			return err
		}
		path = "/v1/sandboxes/" + sandbox.ID + path
	}
	var result json.RawMessage
	var request any
	if body != nil {
		request = body
	}
	if err := c.Do(ctx, method, path, request, &result, ""); err != nil {
		return err
	}
	return a.print(result)
}
