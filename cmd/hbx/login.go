package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func randomToken() (string, error) {
	b := make([]byte, 32)
	_, e := rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b), e
}
func isLoopbackOrigin(raw string) bool {
	u, e := url.Parse(raw)
	if e != nil {
		return false
	}
	h := u.Hostname()
	ip := net.ParseIP(h)
	return h == "localhost" || (ip != nil && ip.IsLoopback())
}
func (a *app) login(ctx context.Context, args []string) error {
	fs := a.flags("login")
	server := fs.String("url", "", "control HTTPS origin (HBX_URL, saved control or "+hostedControl+")")
	ca := fs.String("ca", "", "pinned control CA PEM")
	issuer := fs.String("issuer", "", "OIDC issuer")
	offline := fs.Bool("offline-access", false, "request a refresh token for unattended creator daemon use")
	noBrowser := fs.Bool("no-browser", false, "print the authorization link without launching a browser")
	clientID := fs.String("client-id", "", "OIDC public client ID")
	dev := fs.Bool("dev", false, "automate explicit loopback fixture identity selection")
	subject := fs.String("subject", "", "alice or bob; requires --dev and loopback issuer")
	if e := parse(fs, args); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return usageError("login takes no arguments")
	}
	if err := checkPath(a.config); err != nil {
		return err
	}
	if *server == "" {
		*server = os.Getenv("HBX_URL")
	}
	if cfg, err := a.loadConfig(); err == nil {
		if *server == "" {
			*server = cfg.URL
		}
		if *ca == "" && strings.TrimRight(*server, "/") == cfg.URL {
			*ca = cfg.CAFile
		}
	}
	if *server == "" {
		*server = hostedControl
	}
	*server = strings.TrimRight(*server, "/")
	if *ca != "" {
		path, err := filepath.Abs(*ca)
		if err != nil {
			return err
		}
		*ca = path
	}
	discovery, err := client.NewCLI(client.Config{URL: *server, CAFile: *ca, SystemRoots: *ca == ""}, version)
	if err != nil {
		return usageError(err.Error())
	}
	defer discovery.Close()
	if !a.json {
		fmt.Fprintln(a.errout, "Control plane:", *server)
	}
	if *issuer == "" {
		var meta struct {
			Issuer   string `json:"oidc_issuer"`
			ClientID string `json:"oidc_client_id"`
		}
		dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		if err := discovery.Do(dctx, "GET", "/v1/discovery", nil, &meta, ""); err != nil {
			return fmt.Errorf("control discovery failed; supply --issuer and check --ca: %w", err)
		}
		if meta.Issuer == "" {
			return usageError("control does not advertise a public issuer; supply --issuer")
		}
		*issuer = meta.Issuer
		if *clientID == "" {
			*clientID = meta.ClientID
		}
	}
	if *clientID == "" {
		*clientID = "hybridbox-cli"
	}
	if (*subject != "" || *dev) && (!*dev || (*subject != "alice" && *subject != "bob") || !isLoopbackOrigin(*issuer)) {
		return usageError("fixture selection requires --dev --subject alice|bob and a loopback issuer")
	}
	u, e := url.Parse(*issuer)
	if e != nil || !safeLoginURL(*issuer) || u.RawQuery != "" {
		return usageError("OIDC issuer must use HTTPS (HTTP allowed only for loopback)")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	provider, e := oidc.NewProvider(ctx, *issuer)
	if e != nil {
		return fmt.Errorf("OIDC discovery failed: %w", e)
	}
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		return e
	}
	defer ln.Close()
	state, e := randomToken()
	if e != nil {
		return e
	}
	nonce, e := randomToken()
	if e != nil {
		return e
	}
	verifier, e := randomToken()
	if e != nil {
		return e
	}
	sum := sha256.Sum256([]byte(verifier))
	callback := "http://" + ln.Addr().String() + "/callback"
	cfg := oauth2.Config{ClientID: *clientID, Endpoint: provider.Endpoint(), RedirectURL: callback, Scopes: []string{oidc.ScopeOpenID, "profile"}}
	if *offline {
		cfg.Scopes = append(cfg.Scopes, "offline_access")
	}
	cfg.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	if !safeLoginURL(cfg.Endpoint.AuthURL) || !safeLoginURL(cfg.Endpoint.TokenURL) {
		return errors.New("unsafe OIDC endpoint")
	}
	if *dev && (!isLoopbackOrigin(cfg.Endpoint.AuthURL) || !isLoopbackOrigin(cfg.Endpoint.TokenURL)) {
		return errors.New("development OIDC endpoints must remain loopback")
	}
	codes := make(chan string, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Query().Get("state") != state || r.URL.Query().Get("code") == "" {
			http.Error(w, "Invalid login callback", 400)
			return
		}
		select {
		case codes <- r.URL.Query().Get("code"):
			fmt.Fprintln(w, "Login received. Return to the terminal.")
		default:
			http.Error(w, "Callback already used", 409)
		}
	})
	callbackServer := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go callbackServer.Serve(ln)
	defer callbackServer.Close()
	authURL := cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.SetAuthURLParam("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:])), oauth2.SetAuthURLParam("code_challenge_method", "S256"))
	if *dev {
		au, e := url.Parse(authURL)
		if e != nil {
			return e
		}
		if !isLoopbackOrigin(au.String()) {
			return errors.New("development authorization endpoint must remain loopback")
		}
		q := au.Query()
		q.Set("subject", *subject)
		au.RawQuery = q.Encode()
		req, e := http.NewRequestWithContext(ctx, "GET", au.String(), nil)
		if e != nil {
			return e
		}
		hc := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 5 || !isLoopbackOrigin(req.URL.String()) {
				return errors.New("fixture redirect left loopback")
			}
			return nil
		}}
		resp, e := hc.Do(req)
		if e != nil {
			return e
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return &cliError{3, errors.New("development login authorization failed")}
		}
	} else {
		if a.json {
			fmt.Fprintln(a.errout, "Control plane:", *server)
		}
		fmt.Fprintf(a.errout, "Open this URL to sign in:\n%s\n", authURL)
		if !*noBrowser && a.interactive() && safeLoginURL(authURL) {
			_ = openBrowser(authURL)
		}
	}
	var code string
	select {
	case code = <-codes:
	case <-ctx.Done():
		return ctx.Err()
	}
	tok, e := cfg.Exchange(ctx, code, oauth2.SetAuthURLParam("code_verifier", verifier))
	if e != nil {
		return &cliError{3, errors.New("OIDC code exchange failed")}
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok {
		return &cliError{3, errors.New("identity provider did not return ID token")}
	}
	id, e := provider.Verifier(&oidc.Config{ClientID: *clientID}).Verify(ctx, raw)
	if e != nil || id.Nonce != nonce {
		return &cliError{3, errors.New("OIDC identity or nonce verification failed")}
	}
	saved := client.Config{URL: *server, CAFile: *ca, SystemRoots: *ca == "", Issuer: *issuer, ClientID: *clientID, Token: raw}
	if *offline {
		if tok.RefreshToken == "" {
			return &cliError{3, errors.New("identity provider did not grant offline access")}
		}
		saved.RefreshToken = tok.RefreshToken
	}
	c, e := client.NewCLI(saved, version)
	if e != nil {
		return e
	}
	defer c.Close()
	var identity protocol.IdentityInfo
	if e = c.Do(ctx, "GET", "/v1/identity", nil, &identity, ""); e != nil {
		return e
	}
	saved.Project = identity.Project
	saved.OrgID = identity.OrgID
	if e = checkPath(a.config); e != nil {
		return e
	}
	if e = client.Save(a.config, saved); e != nil {
		return e
	}
	return a.print(map[string]string{"subject": id.Subject, "role": identity.Role, "project": saved.Project, "config": a.config})
}

const hostedControl = "https://app.hybridbox.singularity-x.ai"

func safeLoginURL(raw string) bool {
	// Check raw provider input before parsing. A platform URL handler may
	// reinterpret separators and quotes when handing the URL to a browser.
	if strings.ContainsAny(raw, "\"'<>`\\") || strings.IndexFunc(raw, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	h := u.Hostname()
	return u.Scheme == "https" || u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1")
}

var openBrowser = func(raw string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", raw)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", raw)
	default:
		cmd = exec.Command("xdg-open", raw)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
