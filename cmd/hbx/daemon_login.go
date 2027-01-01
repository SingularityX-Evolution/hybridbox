package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/SingularityX-Evolution/hybridbox/internal/client"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// This comparison only prevents switching accounts on a local login change.
// Control still authenticates every directory request and session heartbeat.
func loginSubject(raw string) string {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ""
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	defer clear(data)
	var id struct {
		Subject string `json:"sub"`
	}
	if json.Unmarshal(data, &id) != nil {
		return ""
	}
	return id.Subject
}

func creatorLogin(ctx context.Context, path string, current client.Config) (client.Config, bool) {
	if checkPath(path) != nil {
		return current, false
	}
	next, err := client.Load(path)
	if err != nil {
		return current, false
	}
	scope := next
	scope.Token, scope.RefreshToken = current.Token, current.RefreshToken
	subject := loginSubject(current.Token)
	if scope != current || subject == "" || loginSubject(next.Token) != subject {
		return current, false
	}
	if next.Token != current.Token {
		return next, true
	}
	if next.RefreshToken == "" || next.ClientID == "" || !safeLoginURL(next.Issuer) {
		return current, false
	}

	// Do not allow a redirect to carry refresh credentials to another origin.
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx = oidc.ClientContext(ctx, hc)
	provider, err := oidc.NewProvider(ctx, next.Issuer)
	if err != nil {
		return current, false
	}
	endpoint := provider.Endpoint()
	if !safeLoginURL(endpoint.TokenURL) || !isLoopbackOrigin(next.Issuer) && !strings.HasPrefix(endpoint.TokenURL, "https://") {
		return current, false
	}
	endpoint.AuthStyle = oauth2.AuthStyleInParams
	cfg := oauth2.Config{ClientID: next.ClientID, Endpoint: endpoint}
	tok, err := cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: next.RefreshToken}).Token()
	if err != nil {
		return current, false
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return current, false
	}
	id, err := provider.Verifier(&oidc.Config{ClientID: next.ClientID}).Verify(ctx, raw)
	if err != nil || id.Subject != subject {
		return current, false
	}
	// Respect logout, project changes and interactive login during exchange.
	if checkPath(path) != nil {
		return current, false
	}
	saved, err := client.Load(path)
	if err != nil || saved != next || ctx.Err() != nil {
		return current, false
	}
	next.Token = raw
	if tok.RefreshToken != "" {
		next.RefreshToken = tok.RefreshToken
	}
	if client.Save(path, next) != nil {
		return current, false
	}
	return next, true
}
