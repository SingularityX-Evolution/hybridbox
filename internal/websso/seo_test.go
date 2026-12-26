package websso

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAppSiteIsolation(t *testing.T) {
	f := setup(t)
	cfg := f.s.cfg
	cfg.PublicOrigin = "https://app.hybridbox.singularity-x.ai"
	cfg.PreviewBaseDomain = "preview.hybridbox.singularity-x.ai"
	for site, target := range map[string]string{"": "https://hybridbox.singularity-x.ai/", "https://www.example.test": "https://www.example.test/"} {
		cfg.PublicSiteURL = site
		s, err := newServer(context.Background(), cfg, f.issuer.Client())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		f.s = s
		for _, method := range []string{"GET", "HEAD"} {
			for _, path := range []string{"/?code=private", "/index.html", "/index.html?code=private"} {
				w := f.request(method, path, nil, nil)
				if w.Code != 301 || w.Header().Get("Location") != target {
					t.Fatalf("%s %s redirect: %d %v", method, path, w.Code, w.Header())
				}
			}
			w := f.request(method, "/robots.txt", nil, nil)
			if w.Code != 200 || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" || (method == "GET" && w.Body.String() != "User-agent: *\nDisallow: /\n") || (method == "HEAD" && w.Body.Len() != 0) {
				t.Fatalf("robots: %v %q", w, w.Body.String())
			}
		}
		if w := f.request("GET", "/", nil, map[string]string{"Sec-Fetch-Site": "same-site"}); w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	for _, bad := range []string{cfg.PublicOrigin + "/", "http://www.example.test", "https://user@www.example.test", "https://example.test/?q=x"} {
		cfg.PublicSiteURL = bad
		if s, err := newServer(context.Background(), cfg, f.issuer.Client()); err == nil {
			s.Close()
			t.Fatalf("accepted %q", bad)
		}
	}
	cookie, _ := f.login("alice")
	for _, tc := range []struct {
		path   string
		cookie *http.Cookie
		status int
	}{
		{"/login", nil, 200}, {"/login/", cookie, 303}, {"/console/", nil, 303}, {"/console/", cookie, 200},
	} {
		w := f.request("GET", tc.path, tc.cookie, nil)
		if w.Code != tc.status || w.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
			t.Fatalf("%s: %d %v", tc.path, w.Code, w.Header())
		}
	}
	for _, tc := range []struct {
		path   string
		status int
	}{
		{"3000-sbx-demo.preview.hybridbox.singularity-x.ai/", 401},
		{"3000-sbx-demo.preview.hybridbox.singularity-x.ai/_hbx_auth", 400},
		{"9222-sbx-demo.preview.hybridbox.singularity-x.ai/", 403},
	} {
		w := httptest.NewRecorder()
		f.s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "https://"+tc.path, nil))
		if w.Code != tc.status || w.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
			t.Fatalf("%s: %d %v", tc.path, w.Code, w.Header())
		}
	}
}
