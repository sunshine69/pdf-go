package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The designer endpoints: the contract the browser binds to.
//
// What is specific to these handlers, and therefore worth pinning here rather
// than in the packages they call: everything is keyed by the document's sha and
// not by an envelope id; a drawing survives an upload of the same bytes; the
// document is cached and revalidates; a refused save names the box; and dispatch
// creates an envelope whose template carries the fields the operator drew,
// rather than the file they uploaded.

func designerPut(t *testing.T, ts *httptest.Server, token, sha, jsonBody string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/designer/"+sha+"/layout",
		strings.NewReader(jsonBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	return res.StatusCode, decode(t, res)
}

func designerGet(t *testing.T, ts *httptest.Server, token, path string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, b
}

func designerUploadPDF(t *testing.T, ts *httptest.Server, token string, pdfBytes []byte) (int, map[string]any) {
	t.Helper()
	var body bytes.Buffer
	w := newMultipart(t, &body, pdfBytes, map[string]string{"filename": "form.pdf"})
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/designer/upload", &body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	return res.StatusCode, decode(t, res)
}

func designerPost(t *testing.T, ts *httptest.Server, token, path string, body io.Reader, contentType string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	return res.StatusCode, decode(t, res)
}

// 1. Upload answers the sha, the page count, and whatever was drawn before.
func TestDesignerUploadAnswersWithTheDrawing(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)
	tpl := testTemplate(t)

	code, body := designerUploadPDF(t, ts, token, tpl)
	if code != http.StatusOK {
		t.Fatalf("upload: %d %v", code, body)
	}
	sha, _ := body["sha"].(string)
	if len(sha) != 64 {
		t.Fatalf("sha is %q, want 64 hex characters", sha)
	}
	if pages, ok := body["pages"].(float64); !ok || pages < 1 {
		t.Errorf("pages is %v, want at least 1", body["pages"])
	}
	// Nothing drawn yet, and that has to be an empty list rather than a null the
	// client has to guard against before it can call .length.
	boxes, ok := body["layouts"].([]any)
	if !ok {
		t.Fatalf("layouts is %T, want a list", body["layouts"])
	}
	if len(boxes) != 0 {
		t.Errorf("a new document reports %d drawn boxes, want 0", len(boxes))
	}

	// Draw one box, then upload the same bytes again. The second upload is the
	// reopen case, and the drawing has to be waiting in the response — otherwise
	// the operator reloads and finds a blank page.
	if code, body := designerPut(t, ts, token, sha,
		`{"boxes":[{"name":"Lessor name","page":1,"kind":"text","x":60,"y":700,"w":200,"h":24}]}`); code != http.StatusOK {
		t.Fatalf("put layout: %d %v", code, body)
	}
	_, again := designerUploadPDF(t, ts, token, tpl)
	boxes, _ = again["layouts"].([]any)
	if len(boxes) != 1 {
		t.Fatalf("re-upload reports %d drawn boxes, want 1: %v", len(boxes), again["layouts"])
	}
	first, _ := boxes[0].(map[string]any)
	if first["name"] != "Lessor name" {
		t.Errorf("re-upload returned the box %q, want %q", first["name"], "Lessor name")
	}
	// The same bytes hash the same, so the drawing is still attached rather than
	// orphaned onto a second copy of the document.
	if again["sha"] != sha {
		t.Errorf("re-upload got sha %v, want the same %s", again["sha"], sha)
	}
}

// 2. The document is served whole, cached, and revalidates by its own sha.
func TestDesignerDocumentCachesAndRevalidates(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)
	_, up := designerUploadPDF(t, ts, token, testTemplate(t))
	sha, _ := up["sha"].(string)

	res, got := designerGet(t, ts, token, "/api/v1/designer/"+sha+"/document")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("document: %d", res.StatusCode)
	}
	if !bytes.HasPrefix(got, []byte("%PDF-")) {
		t.Errorf("document body starts %q, want a PDF", got[:min(8, len(got))])
	}
	// The whole of the file. pdf.js draws every page and every thumbnail from
	// this one response, so a truncated body is a form with pages missing rather
	// than an error anybody can see.
	if want, _ := up["bytes"].(float64); int64(len(got)) != int64(want) {
		t.Errorf("served %d bytes, upload reported %v", len(got), up["bytes"])
	}
	etag := res.Header.Get("ETag")
	if etag != `"`+sha+`"` {
		t.Errorf("ETag is %q, want the sha quoted", etag)
	}
	if cc := res.Header.Get("Cache-Control"); !strings.Contains(cc, "max-age") {
		t.Errorf("Cache-Control is %q; a document named by its hash is cacheable, and refetching a "+
			"whole PDF per page is what this endpoint exists to avoid", cc)
	}

	// Conditional request: a 304 with no body.
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/designer/"+sha+"/document", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("If-None-Match", etag)
	r2, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Body.Close()
	if r2.StatusCode != http.StatusNotModified {
		t.Errorf("If-None-Match: %d, want 304", r2.StatusCode)
	}

	// An unknown sha is a 404, not a 500 from a failed file read.
	res, _ = designerGet(t, ts, token, "/api/v1/designer/"+strings.Repeat("a", 64)+"/document")
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown sha: %d, want 404", res.StatusCode)
	}
	// And a sha that is not a sha — the path value goes straight into a file
	// lookup, so this is where a traversal attempt has to be stopped.
	res, _ = designerGet(t, ts, token, "/api/v1/designer/../../etc/document")
	if res.StatusCode == http.StatusOK {
		t.Error("a malformed sha was served as if it were a document")
	}
}

// 3. A layout saves, reads back, and a bad box names itself.
func TestDesignerLayoutSaveAndRead(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)
	_, up := designerUploadPDF(t, ts, token, testTemplate(t))
	sha, _ := up["sha"].(string)

	// The fixture is a one page form, so both boxes sit on page 1. The page
	// ceiling is exercised by the refusal below, which sends max_pages the
	// document does not have.
	boxes := `{"max_pages":` + fmt.Sprint(int(up["pages"].(float64))) + `,"boxes":[
		{"name":"Text Field 1","page":1,"kind":"text","x":60,"y":700,"w":200,"h":24,"required":true},
		{"name":"Text Field 2","page":1,"kind":"text","x":60,"y":640,"w":300,"h":24,"default_value":"Asteroid Ltd"}]}`
	if code, body := designerPut(t, ts, token, sha, boxes); code != http.StatusOK {
		t.Fatalf("put: %d %v", code, body)
	}

	res, raw := designerGet(t, ts, token, "/api/v1/designer/"+sha+"/layout")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("get layout: %d", res.StatusCode)
	}
	var got struct {
		Boxes []struct {
			Name         string  `json:"name"`
			Page         int     `json:"page"`
			X            float64 `json:"x"`
			Y            float64 `json:"y"`
			W            float64 `json:"w"`
			H            float64 `json:"h"`
			Required     bool    `json:"required"`
			DefaultValue string  `json:"default_value"`
		} `json:"boxes"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode layout: %v (%s)", err, raw)
	}
	if len(got.Boxes) != 2 {
		t.Fatalf("read back %d boxes, want 2", len(got.Boxes))
	}
	if got.Boxes[0].Name != "Text Field 1" || got.Boxes[0].Page != 1 || got.Boxes[0].X != 60 ||
		got.Boxes[0].W != 200 || got.Boxes[0].H != 24 {
		t.Errorf("box 1 came back as %+v", got.Boxes[0])
	}
	if !got.Boxes[0].Required {
		t.Error("the required flag did not survive the round trip")
	}

	// Refusals. Each has to name the box, because the operator is looking at a
	// page of them and "invalid" sends them hunting.
	for _, tc := range []struct{ what, body string }{
		{"duplicate name", `{"boxes":[{"name":"Same","page":1,"kind":"text","x":0,"y":0,"w":10,"h":10},
			{"name":"Same","page":1,"kind":"text","x":0,"y":20,"w":10,"h":10}]}`},
		{"zero height", `{"boxes":[{"name":"Flat","page":1,"kind":"text","x":0,"y":0,"w":100,"h":0}]}`},
		{"page past the end", `{"max_pages":2,"boxes":[{"name":"Off","page":9,"kind":"text","x":0,"y":0,"w":10,"h":10}]}`},
		{"kind we cannot draw", `{"boxes":[{"name":"Tick","page":1,"kind":"checkbox","x":0,"y":0,"w":12,"h":12}]}`},
	} {
		code, body := designerPut(t, ts, token, sha, tc.body)
		if code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400 (%v)", tc.what, code, body)
			continue
		}
		if !strings.Contains(strings.ToLower(fmt.Sprint(body)), "boxes") {
			t.Errorf("%s: 400 does not name boxes: %v", tc.what, body)
		}
		// The message is read by an operator, so it must not carry a package
		// prefix. This was not theoretical: the first version quoted the store's
		// own error, and the workbench showed "signstore: layout page 2 is past
		// the document's 1 page(s)" — a true sentence about a package nobody on
		// the page has heard of.
		if msg, ok := body["error"].(map[string]any); ok {
			if m, _ := msg["message"].(string); strings.Contains(m, "signstore:") || strings.Contains(m, "pdf:") {
				t.Errorf("%s: the 400 leaks a package name to the operator: %q", tc.what, m)
			}
		}
	}

	// A refused save must not have cleared what was already there. This is the
	// expensive invariant: the screen was re-rendered from this list, and an
	// operator who loses an afternoon of placement to a typo will not file the
	// bug report that says so.
	res, raw = designerGet(t, ts, token, "/api/v1/designer/"+sha+"/layout")
	var after struct {
		Boxes []map[string]any `json:"boxes"`
	}
	if err := json.Unmarshal(raw, &after); err != nil {
		t.Fatalf("decode after refusals: %v (%s)", err, raw)
	}
	if len(after.Boxes) != 2 {
		t.Errorf("a refused save left %d boxes, want the previous 2", len(after.Boxes))
	}
}

// 4. fielded writes the drawn boxes into the PDF, and the result is a document
// whose fields can be listed by the ordinary extract path.
func TestDesignerFieldedProducesAForm(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)
	tpl := testTemplate(t)
	_, up := designerUploadPDF(t, ts, token, tpl)
	sha, _ := up["sha"].(string)

	// Nothing drawn yet. The artefact has to be the same document under the same
	// sha, not a re-written copy: the bytes are the identity here, so an empty
	// Save that re-serialised the PDF would mint a second document for one form.
	code0, before := designerPost(t, ts, token, "/api/v1/designer/"+sha+"/fielded", nil, "")
	if code0 != http.StatusOK {
		t.Fatalf("fielded with nothing drawn: %d %v", code0, before)
	}
	if n, ok := before["fields"].(float64); !ok || n != 0 {
		t.Errorf("fielded with no drawing reports %v fields, want 0", before["fields"])
	}
	if fs, _ := before["fielded_sha"].(string); fs != sha {
		t.Errorf("drawing nothing produced a different document: %s vs %s", fs, sha)
	}

	if code, body := designerPut(t, ts, token, sha,
		`{"boxes":[{"name":"Drawn date line","page":1,"kind":"text","x":72,"y":700,"w":220,"h":22}]}`); code != http.StatusOK {
		t.Fatalf("put: %d %v", code, body)
	}
	code, body := designerPost(t, ts, token, "/api/v1/designer/"+sha+"/fielded", nil, "")
	if code != http.StatusOK {
		t.Fatalf("fielded: %d %v", code, body)
	}
	fshed, _ := body["fielded_sha"].(string)
	if len(fshed) != 64 {
		t.Fatalf("fielded_sha is %q", body["fielded_sha"])
	}

	// The proof the feature exists: run the workbench's own extract over the
	// fielded artefact and look for the box that was drawn. A field the extract
	// cannot see is a box the signer will never find.
	res, raw := designerGet(t, ts, token, "/api/v1/designer/"+fshed+"/document")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("fetch fielded document: %d", res.StatusCode)
	}
	code2, ex := uploadForm(t, ts, token, raw, nil)
	if code2 != http.StatusOK {
		t.Fatalf("extract fielded: %d %v", code2, ex)
	}
	names := map[string]bool{}
	if list, ok := ex["fields"].([]any); ok {
		for _, f := range list {
			if m, ok := f.(map[string]any); ok {
				names[fmt.Sprint(m["name"])] = true
			}
		}
	}
	if !names["Drawn date line"] {
		t.Errorf("extract of the fielded document does not list the drawn field; it sees %d fields", len(names))
	}
	// And it kept the ones the file shipped with.
	if len(names) <= 1 {
		t.Errorf("the fielded document has %d fields; drawing one must not delete the form", len(names))
	}
}

// 5. Every designer route needs a token.
func TestDesignerEndpointsRequireAuth(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	_, up := designerUploadPDF(t, ts, accessOf(t, ts), testTemplate(t))
	sha, _ := up["sha"].(string)

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/designer/" + sha + "/document"},
		{http.MethodGet, "/api/v1/designer/" + sha + "/layout"},
		{http.MethodPost, "/api/v1/designer/" + sha + "/fielded"},
		{http.MethodPost, "/api/v1/designer/" + sha + "/dispatch"},
	} {
		req, err := http.NewRequest(tc.method, ts.URL+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s anonymously: %d, want 401/403", tc.method, tc.path, res.StatusCode)
		}
	}
	if code, _ := designerPut(t, ts, "", sha, `{"boxes":[]}`); code != http.StatusUnauthorized &&
		code != http.StatusForbidden {
		t.Errorf("anonymous PUT layout: %d, want 401/403", code)
	}
}
