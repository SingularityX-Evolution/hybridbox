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
	"path/filepath"
	"strings"
	"time"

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
	server := fs.String("url", "", "control HTTPS origin")
	ca := fs.String("ca", "", "pinned control CA PEM")
	issuer := fs.String("issuer", "", "OIDC issuer")
	clientID := fs.String("client-id", "hybridbox-cli", "OIDC public client ID")
	dev := fs.Bool("dev", false, "automate explicit loopback fixture identity selection")
	subject := fs.String("subject", "", "alice or bob; requires --dev and loopback issuer")
	if e := parse(fs, args); e != nil {
		return e
	}
	if *server == "" || *ca == "" || *issuer == "" {
		return errors.New("login requires --url, --ca and --issuer")
	}
	if (*subject != "" || *dev) && (!*dev || (*subject != "alice" && *subject != "bob") || !isLoopbackOrigin(*issuer)) {
		return errors.New("fixture selection requires --dev --subject alice|bob and a loopback issuer")
	}
	u, e := url.Parse(*issuer)
	if e != nil || u.User != nil || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackOrigin(*issuer))) {
		return errors.New("OIDC issuer must use HTTPS (HTTP allowed only for loopback)")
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
	cfg.Endpoint.AuthStyle = oauth2.AuthStyleInParams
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
			return errors.New("development login authorization failed")
		}
	} else {
		fmt.Fprintf(a.errout, "Open this URL to sign in:\n%s\n", authURL)
	}
	var code string
	select {
	case code = <-codes:
	case <-ctx.Done():
		return errors.New("login timed out or was cancelled")
	}
	tok, e := cfg.Exchange(ctx, code, oauth2.SetAuthURLParam("code_verifier", verifier))
	if e != nil {
		return errors.New("OIDC code exchange failed")
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok {
		return errors.New("identity provider did not return ID token")
	}
	id, e := provider.Verifier(&oidc.Config{ClientID: *clientID}).Verify(ctx, raw)
	if e != nil || id.Nonce != nonce {
		return errors.New("OIDC identity or nonce verification failed")
	}
	caPath, e := filepath.Abs(*ca)
	if e != nil {
		return e
	}
	saved := client.Config{URL: strings.TrimRight(*server, "/"), CAFile: caPath, Issuer: *issuer, ClientID: *clientID, Token: raw}
	c, e := client.New(saved)
	if e != nil {
		return e
	}
	defer c.Close()
	var identity protocol.IdentityInfo
	if e = c.Do(ctx, "GET", "/v1/identity", nil, &identity, ""); e != nil {
		return e
	}
	saved.Project = identity.Project
	if e = client.Save(a.config, saved); e != nil {
		return e
	}
	return a.print(map[string]string{"subject": id.Subject, "role": identity.Role, "project": saved.Project, "config": a.config})
}
