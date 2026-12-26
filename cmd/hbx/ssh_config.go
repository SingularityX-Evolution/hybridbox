package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Durable bindings contain no credentials, peer addresses or boot-scoped
// capabilities. The proxy re-resolves the current boot under this identity.
type sshLocal struct {
	Alias, SandboxID, Project, Subject, NodeID    string
	Origin, CAHash, ClientPath, Program, Identity string
	HostKey, Fingerprint                          string
	PinRevision                                   int64
	Included                                      bool
}

func (l sshLocal) id() string {
	sum := sha256.Sum256([]byte(strings.Join([]string{l.Origin, l.CAHash, l.Project, l.Subject, l.SandboxID}, "\x00")))
	return fmt.Sprintf("hbx-%x", sum[:16])
}

func sshTrust(cfg client.Config) (string, error) {
	if !filepath.IsAbs(cfg.CAFile) {
		return "", errors.New("SSH requires an absolute pinned CA path")
	}
	ca, e := os.ReadFile(cfg.CAFile)
	if e != nil {
		return "", e
	}
	return fmt.Sprintf("%x", sha256.Sum256(ca)), nil
}

var sshAlias = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
var sshPath = regexp.MustCompile(`^[A-Za-z0-9_./ :+@-]+$`)

func (l sshLocal) render(root string) (string, error) {
	key, fp, e := protocol.CanonicalSSHKey(l.HostKey)
	if e != nil || key != l.HostKey || fp != l.Fingerprint || l.PinRevision < 1 || !protocol.ValidID(l.SandboxID) || !sshAlias.MatchString(l.Alias) {
		return "", errors.New("invalid SSH host binding")
	}
	for _, p := range []string{root, l.ClientPath, l.Identity, l.Program} {
		if !filepath.IsAbs(p) || !sshPath.MatchString(filepath.ToSlash(p)) || strings.HasPrefix(filepath.ToSlash(p), "//") {
			return "", errors.New("unsafe path in SSH configuration")
		}
	}
	return fmt.Sprintf(`Host %s
    HostName %s.invalid
    User sbx
    Port 22
    HostKeyAlias %s
    HostKeyAlgorithms ssh-ed25519
    StrictHostKeyChecking yes
    CheckHostIP no
    UpdateHostKeys no
    UserKnownHostsFile "%s/known_hosts"
    GlobalKnownHostsFile "%s/empty_global_hosts"
    IdentityFile "%s"
    IdentitiesOnly yes
    PreferredAuthentications publickey
    ForwardAgent no
    ClearAllForwardings yes
    ControlMaster no
    ControlPath none
    ProxyCommand "%s" --config "%s" ssh-proxy %s --binding %s
`, l.Alias, l.id(), l.id(), filepath.ToSlash(root), filepath.ToSlash(root), filepath.ToSlash(l.Identity), filepath.ToSlash(l.Program), filepath.ToSlash(l.ClientPath), l.SandboxID, l.id()), nil
}

const sshInclude = "# >>> hbx >>>\nInclude ~/.ssh/hbx/config\n# <<< hbx <<<\n"

func sshTop(existing string, aliases []string) (string, error) {
	body := strings.TrimPrefix(existing, sshInclude)
	if strings.Contains(body, ">>> hbx") || strings.Contains(body, "<<< hbx") || strings.ContainsRune(body, 0) {
		return "", errors.New("conflicting hbx markers")
	}
	if len(aliases) == 0 {
		return body, nil
	}
	for _, line := range strings.Split(body, "\n") {
		words := strings.Fields(strings.ReplaceAll(strings.ToLower(strings.TrimSpace(line)), "=", " "))
		if len(words) == 0 || strings.HasPrefix(words[0], "#") {
			continue
		}
		switch words[0] {
		case "match", "include":
			return "", errors.New("complex OpenSSH configuration, use a separate -F file")
		case "host":
			for _, pat := range words[1:] {
				if strings.HasPrefix(pat, "#") {
					break
				}
				if pat == "*" {
					continue
				}
				if strings.ContainsAny(pat, "*?![]\"'\\") {
					return "", errors.New("complex Host pattern, use a separate -F file")
				}
				for _, alias := range aliases {
					if strings.EqualFold(alias, pat) {
						return "", fmt.Errorf("existing SSH alias %s", alias)
					}
				}
			}
		}
	}
	return sshInclude + body, nil
}

func sshRead(p string) ([]byte, error) {
	b, e := client.ReadPrivateFile(p, 1<<20)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	return b, e
}

func sshRoot() (string, error) {
	home, e := os.UserHomeDir()
	if e != nil {
		return "", e
	}
	root := filepath.Join(home, ".ssh", "hbx")
	for _, p := range []string{filepath.Dir(root), root, filepath.Join(root, "bindings")} {
		if e = client.EnsurePrivateDir(p); e != nil {
			return "", e
		}
		st, e := os.Lstat(p)
		if e != nil || !st.IsDir() || runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
			return "", fmt.Errorf("expected private directory %s", p)
		}
	}
	return root, nil
}

func readSSHLocal(root, id string) (sshLocal, error) {
	var l sshLocal
	if !protocol.ValidID(id) {
		return l, errors.New("invalid binding ID")
	}
	data, e := client.ReadPrivateFile(filepath.Join(root, "bindings", id+".json"), 32768)
	if e != nil {
		return l, e
	}
	if json.Unmarshal(data, &l) != nil || l.id() != id {
		return l, errors.New("invalid SSH binding")
	}
	_, e = l.render(root)
	return l, e
}

func sshLocals(root string) ([]sshLocal, error) {
	entries, e := os.ReadDir(filepath.Join(root, "bindings"))
	if e != nil {
		return nil, e
	}
	var list []sshLocal
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		l, e := readSSHLocal(root, strings.TrimSuffix(entry.Name(), ".json"))
		if e != nil {
			return nil, e
		}
		list = append(list, l)
	}
	return list, nil
}

func sshFiles(root string, list []sshLocal) (map[string]string, []string, error) {
	files := map[string]string{"empty_global_hosts": "", "known_hosts": "", "config": ""}
	var aliases []string
	for _, l := range list {
		conf, e := l.render(root)
		if e != nil {
			return nil, nil, e
		}
		files["known_hosts"] += l.id() + " " + l.HostKey + "\n"
		files[l.id()+".conf"] = conf
		data, _ := json.MarshalIndent(l, "", "  ")
		files[filepath.Join("bindings", l.id()+".json")] = string(data) + "\n"
		if l.Included {
			if slices.ContainsFunc(aliases, func(s string) bool { return strings.EqualFold(s, l.Alias) }) {
				return nil, nil, errors.New("duplicate SSH alias")
			}
			aliases = append(aliases, l.Alias)
			files["config"] += conf
		}
	}
	if len(aliases) > 0 {
		files["config"] += "Host *\n"
	}
	return files, aliases, nil
}

// Serialize read/modify/write, reject manual edits before changing anything,
// and replace the user's primary configuration last.
func saveSSHLocal(root string, add *sshLocal, remove, expect string, include bool) error {
	lock := filepath.Join(root, "write.lock")
	if e := client.CreatePrivateFile(lock, nil); e != nil {
		return fmt.Errorf("SSH config lock: %w", e)
	}
	defer os.Remove(lock)
	prev, e := sshLocals(root)
	if e != nil {
		return e
	}
	old, _, e := sshFiles(root, prev)
	if e != nil {
		return e
	}
	var list []sshLocal
	for _, l := range prev {
		if add != nil && l.id() == add.id() {
			if (l.HostKey != add.HostKey || l.PinRevision != add.PinRevision || l.NodeID != add.NodeID) && (expect != add.Fingerprint || l.PinRevision >= add.PinRevision) {
				return errors.New("SSH pin changed, explicitly refresh and verify fingerprint")
			}
			if !include && l.Included {
				add.Alias = l.Alias
				add.Included = true
			}
			continue
		}
		if add == nil && (remove == "" || remove == l.SandboxID || strings.EqualFold(remove, l.Alias)) {
			continue
		}
		list = append(list, l)
	}
	if add != nil {
		list = append(list, *add)
	} else if remove != "" && len(list)+1 != len(prev) {
		return errors.New("expected one local alias or sandbox ID")
	}
	slices.SortFunc(list, func(a, b sshLocal) int { return strings.Compare(a.id(), b.id()) })
	next, aliases, e := sshFiles(root, list)
	if e != nil {
		return e
	}
	top := filepath.Join(filepath.Dir(root), "config")
	var current []byte
	var replacement string
	if include {
		current, e = sshRead(top)
		if e != nil {
			return e
		}
		replacement, e = sshTop(string(current), aliases)
		if e != nil {
			return e
		}
	}
	for path := range old {
		if _, ok := next[path]; !ok {
			data, err := sshRead(filepath.Join(root, path))
			if err != nil {
				return err
			}
			if data != nil && string(data) != old[path] {
				return fmt.Errorf("refusing to remove modified hbx file %s", path)
			}
		}
	}
	for path := range next {
		raw, e := sshRead(filepath.Join(root, path))
		if e != nil {
			return e
		}
		if raw != nil && string(raw) != old[path] {
			return fmt.Errorf("refusing to overwrite modified hbx file %s", path)
		}
	}
	if include && current != nil && replacement != string(current) {
		if e = client.CreatePrivateFile(filepath.Join(root, protocol.NewID("backup")), current); e != nil {
			return e
		}
	}
	for path, content := range next {
		if e = client.WritePrivateFile(filepath.Join(root, path), []byte(content)); e != nil {
			return e
		}
	}
	for path := range old {
		if _, ok := next[path]; !ok {
			if e = os.Remove(filepath.Join(root, path)); e != nil && !errors.Is(e, os.ErrNotExist) {
				return e
			}
		}
	}
	if include && replacement != string(current) {
		verify, e := sshRead(top)
		if e != nil || !bytes.Equal(verify, current) {
			return errors.New("SSH config changed concurrently, retry")
		}
		return client.WritePrivateFile(top, []byte(replacement))
	}
	return nil
}

func (a *app) sshConfig(ctx context.Context, args []string, native bool) error {
	fs := a.flags("ssh")
	identity := fs.String("identity", "", "path to local identity")
	var write, remove, refresh bool
	var alias, expect string
	var argv []string
	if native {
		if a.json {
			return errors.New("ssh does not support --json")
		}
		if i := slices.Index(args, "--"); i >= 0 {
			argv = args[i+1:]
			args = args[:i]
		}
	} else {
		fs.BoolVar(&write, "write", false, "install managed Include")
		fs.BoolVar(&remove, "remove", false, "remove local configuration")
		fs.BoolVar(&refresh, "refresh-host-key", false, "accept an approved new pin")
		fs.StringVar(&expect, "expect", "", "expected SHA256 fingerprint")
		fs.StringVar(&alias, "alias", "", "local SSH alias")
	}
	if e := parse(fs, args); e != nil {
		return e
	}
	if fs.NArg() > 1 || native && fs.NArg() != 1 || refresh != (expect != "") || refresh && (!write || remove) || alias != "" && !sshAlias.MatchString(alias) {
		return errors.New("invalid sandbox, alias or pin refresh options")
	}
	root, e := sshRoot()
	if e != nil {
		return e
	}
	if remove {
		return saveSSHLocal(root, nil, fs.Arg(0), "", true)
	}
	if fs.NArg() == 0 {
		if refresh || alias != "" || *identity != "" {
			return errors.New("sandbox required")
		}
		list, e := sshLocals(root)
		if e != nil {
			return e
		}
		for _, l := range list {
			if write {
				l.Included = true
				if e = saveSSHLocal(root, &l, "", "", true); e != nil {
					return e
				}
			}
			conf, _ := l.render(root)
			fmt.Fprint(a.out, conf)
		}
		return nil
	}
	c, cfg, e := a.open()
	if e != nil {
		return e
	}
	defer c.Close()
	sb, e := resolveSandbox(ctx, c, fs.Arg(0))
	if e != nil {
		return e
	}
	b, e := sshInfo(ctx, c, sb)
	if e != nil {
		return e
	}
	if refresh && expect != b.HostKeySHA256 {
		return errors.New("expected fingerprint does not match control pin")
	}
	ca, e := sshTrust(cfg)
	if e != nil {
		return e
	}
	path, e := filepath.Abs(a.readConfigPath())
	if e != nil {
		return e
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	if alias == "" {
		alias = "hbx-" + sb.ID
	}
	explicitIdentity := *identity != ""
	if *identity == "" {
		*identity = filepath.Join(filepath.Dir(root), "id_ed25519")
	}
	identityPath, e := filepath.Abs(*identity)
	if e != nil {
		return e
	}
	l := sshLocal{Alias: alias, Project: b.Project, Subject: b.Subject, SandboxID: b.SandboxID, NodeID: b.NodeID, HostKey: b.HostPublicKey, Fingerprint: b.HostKeySHA256, PinRevision: b.PinRevision, Origin: cfg.URL, CAHash: ca, ClientPath: path, Program: exe, Identity: identityPath, Included: write}
	if native {
		prev, err := readSSHLocal(root, l.id())
		if err == nil && prev.Included {
			l = prev
			if !l.matches(b) {
				return errors.New("refresh SSH binding before connecting")
			}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	conf, e := l.render(root)
	if e != nil {
		return e
	}
	if write || native {
		if e = saveSSHLocal(root, &l, "", expect, write); e != nil {
			return e
		}
	}
	if !native {
		_, e = fmt.Fprint(a.out, conf)
		return e
	}
	opts := []string{"-F", filepath.Join(root, l.id()+".conf")}
	if explicitIdentity && identityPath != l.Identity {
		opts = append(opts, "-i", identityPath)
	}
	opts = append(opts, l.Alias)
	for _, arg := range argv {
		opts = append(opts, "'"+strings.ReplaceAll(arg, "'", "'\\''")+"'")
	}
	proc := exec.CommandContext(ctx, "ssh", opts...)
	proc.Stdin = a.in
	proc.Stdout = a.out
	proc.Stderr = a.errout
	e = proc.Run()
	var exit *exec.ExitError
	if errors.As(e, &exit) && exit.ExitCode() > 0 {
		return &exitError{code: exit.ExitCode()}
	}
	return e
}
