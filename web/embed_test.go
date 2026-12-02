package web

import (
	"io/fs"
	"strings"
	"testing"
)

// The binary holds the browser's files and nothing else.
//
// web/admin and web/spa hold their own Go tests beside the app, and
// `go:embed spa admin` takes a directory wholesale, so those tests were compiled
// into the server and served: GET /assets/admin/designer_test.go answered 200
// with Go source. That is a source leak from a binary whose whole purpose is to
// hand the browser a page, and it is invisible from the browser — nothing there
// links to it.
func TestEmbeddedAppsHaveNoGoSources(t *testing.T) {
	for _, app := range []string{"admin", "spa"} {
		fsys := SPA(app)
		if fsys == nil {
			t.Fatalf("app %q is not embedded", app)
		}
		err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(p, ".go") {
				t.Errorf("app %q embeds %s — a Go test source is served to the browser", app, p)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %q: %v", app, err)
		}
	}
}

// The exclusion must not take the app with it. These are the three files the
// server hands out on every page load, and the admin app's tests read exactly
// these through SPA.
func TestEmbeddedAppsStillHaveTheirAssets(t *testing.T) {
	for _, app := range []string{"admin", "spa"} {
		for _, name := range []string{"index.html", "app.js", "app.css"} {
			b, err := fs.ReadFile(SPA(app), name)
			if err != nil {
				t.Errorf("app %q has no %s: %v", app, name, err)
				continue
			}
			if len(b) == 0 {
				t.Errorf("app %q: %s is empty", app, name)
			}
		}
	}
	// The pdf.js build and its viewer sheet are what make a document renderable,
	// and the vendored tree is large enough to be excluded by accident.
	for _, name := range []string{
		"vendor/pdfjs/build/pdf.min.mjs",
		"vendor/pdfjs/build/pdf.worker.min.mjs",
		"vendor/pdfjs/web/pdf_viewer.css",
	} {
		if _, err := fs.ReadFile(SPA("admin"), name); err != nil {
			t.Errorf("admin app has no vendored %s: %v", name, err)
		}
	}
	// Templates are a different tree and are not filtered by the app wrapper.
	if _, err := fs.Glob(Templates(), "*.html"); err != nil {
		t.Errorf("templates: %v", err)
	}
}
