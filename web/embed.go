package web

import (
	"embed"
	"io/fs"
	"strings"
)

//go:embed spa admin templates
var files embed.FS

// appFS hides the Go sources that sit inside an app's directory.
//
// `go:embed spa admin` takes each directory wholesale, and the apps' directories
// hold their own Go tests — web/admin/designer_test.go and three more, whose
// only job is to read app.js. Embedded, they are served: GET
// /assets/admin/designer_test.go answered 200 with Go source on a live
// instance. A deployed binary should hold the browser's files and nothing else.
//
// A wrapper rather than an embed pattern because Go has no working exclusion for
// a directory: `//go:exclude *_test.go` is accepted by the compiler and then
// does nothing at all, which is worse than an error. Filtering at the read seam
// is one rule, applies to every route, and is checkable — see embed_test.go.
type appFS struct{ fs.FS }

func isGoSource(name string) bool {
	return strings.HasSuffix(name, ".go")
}

func (a appFS) Open(name string) (fs.File, error) {
	if isGoSource(name) {
		return nil, fs.ErrNotExist
	}
	return a.FS.Open(name)
}

func (a appFS) ReadFile(name string) ([]byte, error) {
	if isGoSource(name) {
		return nil, fs.ErrNotExist
	}
	return fs.ReadFile(a.FS, name)
}

// ReadDir keeps a listing of the app's directory honest too, so a walk — the
// admin app's own tests, or anything that enumerates assets — cannot see a file
// the server refuses to open.
func (a appFS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(a.FS, name)
	if err != nil {
		return nil, err
	}
	out := make([]fs.DirEntry, 0, len(entries))
	for _, e := range entries {
		if isGoSource(e.Name()) {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

// Templates returns the embedded email templates, rooted at web/templates.
// They are inside the binary, so the service can send mail with no file
// installed on disk.
func Templates() fs.FS {
	sub, err := fs.Sub(files, "templates")
	if err != nil {
		return nil
	}
	return sub
}

// SPA returns the embedded files of one app, rooted at its directory. Go
// sources are not in the answer — see appFS.
func SPA(name string) fs.FS {
	sub, err := fs.Sub(files, name)
	if err != nil {
		return nil
	}
	return appFS{sub}
}
