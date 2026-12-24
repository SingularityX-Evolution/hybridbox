package websso

import (
	"net/http/httptest"
	"testing"
)

func TestWindowsOnboardingUnavailable(t *testing.T) {
	if files, err := loadOnboarding(Config{}); err != nil || files != nil {
		t.Fatal("unexpected default onboarding configuration", err)
	}
	for _, cfg := range []Config{
		{OnboardingBootstrapFile: "bootstrap.json"},
		{OnboardingReleaseDir: "downloads"},
		{OnboardingBootstrapFile: "bootstrap.json", OnboardingReleaseDir: "downloads"},
	} {
		if _, err := loadOnboarding(cfg); err == nil {
			t.Error("Windows accepted node installer configuration")
		}
	}
	s := &Server{}
	for _, path := range []string{"/downloads/release.json", "/api/node-onboarding/bootstrap", "/api/node-onboarding/sessions/pair/claims"} {
		w := httptest.NewRecorder()
		if !s.publicOnboarding(w, httptest.NewRequest("GET", path, nil)) || w.Code != 503 {
			t.Errorf("onboarding route %s status %d", path, w.Code)
		}
	}
	if s.publicOnboarding(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/session", nil)) {
		t.Error("unrelated route blocked")
	}
}
