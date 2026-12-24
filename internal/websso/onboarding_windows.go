package websso

import (
	"errors"
	"net/http"
	"strings"
)

// The node installer uses Unix filesystem locks and space checks. Windows
// clients can use the workspace gateway but cannot host the installer.
// Fail closed instead of forwarding any onboarding route to the bridge.
type onboardingFiles struct{}

func loadOnboarding(c Config) (*onboardingFiles, error) {
	if c.OnboardingBootstrapFile != "" || c.OnboardingReleaseDir != "" {
		return nil, errors.New("node onboarding requires a Linux or macOS gateway")
	}
	return nil, nil
}

func (s *Server) publicOnboarding(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/api/node-onboarding/") && !strings.HasPrefix(r.URL.Path, "/downloads/") {
		return false
	}
	fail(w, 503, "node onboarding unavailable on Windows")
	return true
}
