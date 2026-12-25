//go:build !windows && !hbx_client_only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net/url"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/control"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

func init() {
	control.EnableTenantDirectory()
}

const tenantUsage = `hbx tenant register
hbx tenant orgs|projects list|get|disable [--project ID] [--org ID]
hbx tenant orgs|projects create --slug SLUG [--name NAME] [--org ID]
hbx tenant projects use --project ID
hbx tenant members list|set|add|revoke [--project ID] [--member SUBJECT] [--role owner|operator|viewer]
hbx tenant quotas get|set [--project ID] [--target-project ID] [--scope user|project|org] [--member SUBJECT]
    [--max-sandboxes N] [--max-vcpu N] [--max-memory-mib N] [--max-disk-gib N]
Quota set replaces the scope's limits. Omitted or zero limits inherit defaults.`

func runTenant(a *app, ctx context.Context, args []string) error {
	usage := errors.New(tenantUsage)
	if len(args) == 0 {
		return usage
	}
	cmd := args[0]
	fs := a.flags("tenant " + cmd)
	project := fs.String("project", "", "project ID for this request")
	var org, slug, name, subject, role, scope, targetProject string
	var limits protocol.QuotaSpec
	switch cmd {
	case "register":
	case "orgs", "projects":
		fs.StringVar(&org, "org", "", "organization ID")
		fs.StringVar(&slug, "slug", "", "unique slug")
		fs.StringVar(&name, "name", "", "display name")
	case "members":
		fs.StringVar(&subject, "member", "", "OIDC subject")
		fs.StringVar(&role, "role", "", "owner, operator or viewer")
	case "quotas":
		fs.StringVar(&subject, "member", "", "OIDC subject")
		fs.StringVar(&targetProject, "target-project", "", "quota target for a platform administrator acting from the root project")
		fs.StringVar(&scope, "scope", "user", "user, project or org")
		fs.IntVar(&limits.MaxActiveSandboxes, "max-sandboxes", 0, "active sandbox limit")
		fs.IntVar(&limits.MaxActiveVCPU, "max-vcpu", 0, "active vCPU limit")
		fs.IntVar(&limits.MaxActiveMemoryMiB, "max-memory-mib", 0, "active memory limit in MiB")
		fs.IntVar(&limits.MaxDiskGiB, "max-disk-gib", 0, "disk limit in GiB")
	default:
		return usage
	}
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 1 || *project != "" && !protocol.ValidID(*project) || org != "" && !protocol.ValidID(org) {
		return usage
	}
	action := fs.Arg(0)
	method, path := "GET", "/v1/"+cmd
	var body any
	switch cmd {
	case "register":
		if action != "" || *project != "" {
			return usage
		}
		method = "POST"
	case "orgs", "projects":
		if action != "create" && (slug != "" || name != "") {
			return usage
		}
		switch action {
		case "", "list":
			if org != "" {
				return usage
			}
		case "get", "disable":
			id := org
			if cmd == "projects" {
				if org != "" {
					return usage
				}
				id = *project
			}
			if id == "" {
				return usage
			}
			path += "/" + id
			if action == "disable" {
				method = "DELETE"
			}
		case "create":
			if !protocol.ValidID(slug) || cmd == "orgs" && org != "" {
				return usage
			}
			method = "POST"
			req := map[string]string{"name": name, "slug": slug}
			if org != "" {
				req["org_id"] = org
			}
			body = req
		case "use":
			if cmd != "projects" || *project == "" || org != "" {
				return usage
			}
			path = "/v1/identity"
		default:
			return usage
		}
	case "members":
		switch action {
		case "", "list":
			if role != "" || subject != "" {
				return usage
			}
		case "set", "add":
			if subject == "" || (role != "owner" && role != "operator" && role != "viewer") {
				return usage
			}
			method, body = "PUT", protocol.Member{Subject: subject, Role: role}
		case "revoke":
			if subject == "" || role != "" {
				return usage
			}
			method, body = "DELETE", map[string]string{"subject": subject}
		default:
			return usage
		}
	case "quotas":
		if (scope != "user" && scope != "project" && scope != "org") || subject != "" && scope != "user" {
			return usage
		}
		query := url.Values{"scope_kind": {scope}}
		if targetProject != "" {
			if !protocol.ValidID(targetProject) {
				return usage
			}
			query.Set("project_id", targetProject)
		}
		if subject != "" {
			query.Set("scope_id", subject)
		}
		path += "?" + query.Encode()
		setLimit := false
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "max-sandboxes", "max-vcpu", "max-memory-mib", "max-disk-gib":
				setLimit = true
			}
		})
		switch action {
		case "", "get":
			if setLimit {
				return usage
			}
		case "set":
			if !setLimit || limits.Validate() != nil {
				return usage
			}
			method, body = "PUT", limits
		default:
			return usage
		}
	}
	cfg, err := client.Load(a.readConfigPath())
	if err != nil {
		return err
	}
	if cfg.Token == "" || cfg.KeyFile != "" {
		return errors.New("tenant commands require a user login")
	}
	if *project != "" || cmd == "register" {
		cfg.Project = *project
	}
	if cmd == "members" {
		if !protocol.ValidID(cfg.Project) {
			return usage
		}
		path = "/v1/projects/" + cfg.Project + "/members"
	}
	c, err := client.New(cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	var result json.RawMessage
	if err := c.Do(ctx, method, path, body, &result, ""); err != nil {
		return err
	}
	if action == "use" {
		var info protocol.IdentityInfo
		if json.Unmarshal(result, &info) != nil || info.Project != cfg.Project || info.Subject == "" || info.OrgID == "" {
			return errors.New("control did not confirm project selection")
		}
		if err := client.Save(a.config, cfg); err != nil {
			return err
		}
	}
	return a.print(result)
}
