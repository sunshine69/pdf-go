package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/benoitkugler/pdf/model"

	"github.com/sunshine69/pdf-go/internal/formsrv"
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
// The designer's other half: a document that arrives WITH an AcroForm.
//
// The upload used to answer only with what the operator had drawn, so a template
// that shipped its own fields opened as blank paper and every field had to be
// drawn again by hand. The extracted fields are now part of the same answer, on
// both the upload and the resume, because a resume that showed the saved boxes
// but not the file's own controls would show the operator half the truth.
func TestDesignerUploadAnswersWithTheDocumentsOwnFields(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)

	code, body := designerUploadPDF(t, ts, token, testTemplate(t))
	if code != http.StatusOK {
		t.Fatalf("upload: %d %v", code, body)
	}
	sha, _ := body["sha"].(string)

	fields, ok := body["fields"].([]any)
	if !ok {
		t.Fatalf("fields is %T, want a list: %v", body["fields"], body)
	}
	if len(fields) == 0 {
		t.Fatalf("sample2.pdf has an AcroForm and the upload reported %d fields", len(fields))
	}
	first, _ := fields[0].(map[string]any)
	for _, key := range []string{"name", "type", "page", "hasWidget"} {
		if _, ok := first[key]; !ok {
			t.Errorf("the field list is missing %q, which is what the overlay positions and labels the control with: %v", key, first)
		}
	}

	// The resume has to carry the same list. A reload that redrew the saved boxes
	// and left the file's own fields off the page would be worse than never
	// having overlaid them: the operator would type into nothing.
	if code, body := designerPut(t, ts, token, sha,
		`{"boxes":[{"name":"Extra signature","page":1,"kind":"text","x":60,"y":700,"w":200,"h":24}]}`); code != http.StatusOK {
		t.Fatalf("put layout: %d %v", code, body)
	}
	res, raw := designerGet(t, ts, token, "/api/v1/designer/"+sha+"/layout")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("layout read: %d %s", res.StatusCode, raw)
	}
	var back map[string]any
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if boxes, _ := back["boxes"].([]any); len(boxes) != 1 {
		t.Errorf("resume reports %d boxes, want 1", len(boxes))
	}
	resumed, ok := back["fields"].([]any)
	if !ok || len(resumed) != len(fields) {
		t.Errorf("resume reports %v fields, want the same %d the upload reported", back["fields"], len(fields))
	}
}

// A document that ships its own fields is dispatchable from the designer with
// nothing drawn, when the operator typed into the controls the file already has.
// That is the case the old "nothing is drawn" refusal would have blocked, and the
// reason the refusal had to become "nothing is drawn AND nothing is typed".
func TestDesignerDispatchesADocumentsOwnFieldsWithNothingDrawn(t *testing.T) {
	ts, store := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)
	_, up := designerUploadPDF(t, ts, token, testTemplate(t))
	sha, _ := up["sha"].(string)

	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for k, v := range map[string]string{
		"spec":    `{"fill":{"values":{"Text1":"Ann Example"}},"subject":"s","message":"m"}`,
		"parties": `[{"email":"ann@example.com","name":"Ann","order":1}]`,
		"title":   "Typed on the page",
	} {
		if err := w.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	code, out := designerPost(t, ts, token, "/api/v1/designer/"+sha+"/dispatch", &body, w.FormDataContentType())
	if code != http.StatusCreated {
		t.Fatalf("dispatch with values and no boxes: %d %v, want 201", code, out)
	}
	if n := countRows(t, store, "envelopes"); n != 1 {
		t.Errorf("dispatch created %d envelopes, want 1", n)
	}
	fill, _ := out["fill"].(map[string]any)
	applied, _ := fill["applied"].([]any)
	if len(applied) == 0 {
		t.Errorf("the envelope reports nothing applied: %v", fill)
	}
}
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

	// The value is what the operator typed into the box. It is carried in the
	// layout as default_value and written as the field's /V, so a box saved with
	// its text is a field that arrives filled.
	if code, body := designerPut(t, ts, token, sha,
		`{"boxes":[{"name":"Drawn date line","page":1,"kind":"text","x":72,"y":700,"w":220,"h":22,`+
			`"default_value":"14 March 2026"}]}`); code != http.StatusOK {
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
	names := map[string]string{}
	if list, ok := ex["fields"].([]any); ok {
		for _, f := range list {
			if m, ok := f.(map[string]any); ok {
				names[fmt.Sprint(m["name"])] = fmt.Sprint(m["value"])
			}
		}
	}
	drawn, seen := names["Drawn date line"]
	if !seen {
		t.Errorf("extract of the fielded document does not list the drawn field; it sees %d fields", len(names))
	} else if drawn != "14 March 2026" {
		// The bug this pins: the box was drawn, named, saved and fielded, and the
		// text the operator typed was nowhere in the result, because the client
		// sent default_value:"" and nothing else ever filled it.
		t.Errorf("the drawn field holds %q, want the value the operator typed", drawn)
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

// 6. The designer's own dispatch, end to end. This is the endpoint the browser's
// "Send for signature" button calls, and it is the only place where a drawing
// becomes an envelope. Nothing else in the suite touches it, which is how the
// first version shipped an endpoint that could not answer 201: the shared
// decoder demands a fill, and a form drawn from nothing has no values to fill.
func TestDesignerDispatchCreatesAnEnvelopeOfTheDrawnForm(t *testing.T) {
	ts, store := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)
	tpl := testTemplate(t)
	_, up := designerUploadPDF(t, ts, token, tpl)
	sha, _ := up["sha"].(string)

	boxes := `[{"name":"Vendor signature","page":1,"kind":"text","x":60,"y":640,"w":180,"h":48},` +
		`{"name":"Vendor name","page":1,"kind":"text","x":60,"y":590,"w":200,"h":22}]`
	if code, body := designerPut(t, ts, token, sha, `{"boxes":`+boxes+`}`); code != http.StatusOK {
		t.Fatalf("put layout: %d %v", code, body)
	}

	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	// No template part: the document is the one in the path. newMultipart would
	// add one, so the writer is driven by hand here.
	for k, v := range map[string]string{
		"spec":    `{"subject":"Please sign","message":"The form is ready."}`,
		"parties": `[{"email":"ann@example.com","name":"Ann","order":1},{"email":"ben@example.com","name":"Ben","order":2}]`,
		"title":   "Drawn NDA",
	} {
		if err := w.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	code, out := designerPost(t, ts, token, "/api/v1/designer/"+sha+"/dispatch",
		&body, w.FormDataContentType())
	if code != http.StatusCreated {
		t.Fatalf("dispatch: %d %v", code, out)
	}

	env, _ := out["envelope"].(map[string]any)
	id, _ := env["id"].(string)
	if id == "" {
		t.Fatalf("dispatch returned no envelope id: %v", out)
	}
	if n := countRows(t, store, "envelopes"); n != 1 {
		t.Errorf("dispatch created %d envelopes, want 1", n)
	}

	links, _ := out["links"].([]any)
	if len(links) != 2 {
		t.Fatalf("dispatch returned %d links, want 2", len(links))
	}
	for _, l := range links {
		m, _ := l.(map[string]any)
		if tok, _ := m["token"].(string); len(tok) < 20 {
			t.Errorf("link has no usable token: %v", m["token"])
		}
		if u, _ := m["url"].(string); !strings.Contains(u, "/s/") {
			t.Errorf("link url %q does not point at a signing page", u)
		}
	}

	// The load-bearing assertion: what the parties are asked to sign is the
	// document with the drawn fields, not the flat upload. Extracting the
	// envelope's template must show the box the operator drew.
	res, raw := designerGet(t, ts, token, "/api/v1/envelopes/"+id+"/document")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("fetch envelope document: %d", res.StatusCode)
	}
	code2, ex := uploadForm(t, ts, token, raw, nil)
	if code2 != http.StatusOK {
		t.Fatalf("extract envelope document: %d %v", code2, ex)
	}
	names := map[string]bool{}
	if list, ok := ex["fields"].([]any); ok {
		for _, f := range list {
			if m, ok := f.(map[string]any); ok {
				names[fmt.Sprint(m["name"])] = true
			}
		}
	}
	for _, want := range []string{"Vendor signature", "Vendor name"} {
		if !names[want] {
			t.Errorf("the envelope's document does not carry the drawn field %q; it has %v", want, names)
		}
	}

	// And a template part in this request is refused rather than ignored: a 201
	// over two documents is how a party signs the wrong one.
	var dup bytes.Buffer
	w2 := newMultipart(t, &dup, tpl, map[string]string{
		"spec":    `{"subject":"s","message":"m"}`,
		"parties": `[{"email":"ann@example.com","name":"Ann","order":1}]`,
		"title":   "Duplicate",
	})
	code3, out3 := designerPost(t, ts, token, "/api/v1/designer/"+sha+"/dispatch", &dup, w2.FormDataContentType())
	if code3 != http.StatusBadRequest {
		t.Errorf("dispatch with a template part: %d %v, want 400", code3, out3)
	}
	if n := countRows(t, store, "envelopes"); n != 1 {
		t.Errorf("the refused dispatch still wrote envelopes: %d", n)
	}
}

// A dispatch with a document but no drawing is refused here, not one step later
// by create — and not merely for a nicer message. The template this test uploads
// already carries its own AcroForm, so with the guard removed the request is
// accepted (verified by deleting the guard: 201, and an envelope whose document
// is the untouched upload). The parties would be sent the file's original fields
// while the audit recorded a designer dispatch that placed none of them.
func TestDesignerDispatchRefusesAnEmptyDrawing(t *testing.T) {
	ts, store := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)
	_, up := designerUploadPDF(t, ts, token, testTemplate(t))
	sha, _ := up["sha"].(string)

	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for k, v := range map[string]string{
		"spec":    `{"subject":"s","message":"m"}`,
		"parties": `[{"email":"ann@example.com","name":"Ann","order":1}]`,
		"title":   "Nothing drawn",
	} {
		if err := w.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	code, out := designerPost(t, ts, token, "/api/v1/designer/"+sha+"/dispatch", &body, w.FormDataContentType())
	if code != http.StatusBadRequest {
		t.Fatalf("dispatch with no boxes: %d %v, want 400", code, out)
	}
	if err, _ := out["error"].(map[string]any); err == nil || err["code"] != "invalid_boxes" {
		t.Errorf("empty drawing names the wrong field: %v", out)
	}
	if n := countRows(t, store, "envelopes"); n != 0 {
		t.Errorf("an undrawn dispatch created %d envelopes", n)
	}
}

// 2. A form that reuses one name on two pages is stored with its boxes split.
//
// Form-2 Bond lodgement is the document that asked for this: two lodgements in
// one PDF, each with its own "name" box, both boxes named "name" — which is the
// spec working (one field, two widgets, one value) and makes the form useless for
// its own purpose. Uploading it now answers with the renames it made, and stores
// a document whose controls are one field apiece.
func TestDesignerUploadSplitsSharedFieldNames(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)

	code, up := designerUploadPDF(t, ts, token, sharedNameForm(t))
	if code != http.StatusOK {
		t.Fatalf("upload: %d %v", code, up)
	}
	renames, ok := up["split"].([]any)
	if !ok {
		t.Fatalf("split is %T, want a list: %v", up["split"], up)
	}
	if len(renames) != 1 {
		t.Fatalf("one shared name on page 2 expected one rename, got %v", renames)
	}
	r0, _ := renames[0].(map[string]any)
	if r0["from"] != "name" || r0["page"] != float64(2) {
		t.Errorf("rename is %v, want from \"name\" on page 2", r0)
	}
	to, _ := r0["to"].(string)
	if to == "" || to == "name" {
		t.Errorf("page 2's copy should have a name of its own, got %q", to)
	}

	// The field list the overlay is built from must carry both names, or the
	// operator sees one control and the fill has two.
	names := map[string]bool{}
	for _, f := range up["fields"].([]any) {
		m, _ := f.(map[string]any)
		n, _ := m["name"].(string)
		names[n] = true
	}
	if !names["name"] || !names[to] {
		t.Errorf("the overlay should be told both %q and %q, got %v", "name", to, names)
	}
}

// The split has to be in the STORED bytes, not just in the answer. If it were
// only reported, the overlay (drawn from the stored document) would show one
// field, the dispatch (which fills the stored document) would fill both boxes
// with one value, and the operator would see the bug they reported.
func TestDesignerStoredDocumentIsTheSplitOne(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)

	code, up := designerUploadPDF(t, ts, token, sharedNameForm(t))
	if code != http.StatusOK {
		t.Fatalf("upload: %d %v", code, up)
	}
	sha, _ := up["sha"].(string)

	res, raw := designerGet(t, ts, token, "/api/v1/designer/"+sha+"/document")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("document read: %d %s", res.StatusCode, raw)
	}
	ex, err := formsrv.Extract(raw)
	if err != nil {
		t.Fatalf("the stored document does not extract: %v", err)
	}
	counts := map[string]int{}
	for _, f := range ex.Fields {
		counts[f.Name]++
	}
	if len(counts) != 2 {
		t.Fatalf("the stored document should hold two separate fields, got %v", counts)
	}
	for name, n := range counts {
		if n != 1 {
			t.Errorf("%q is still carried by %d widgets", name, n)
		}
	}
}

// sharedNameForm is the two-lodgement shape: two pages, one field named "name"
// with a widget on each.
func sharedNameForm(t *testing.T) []byte {
	t.Helper()
	box := model.Rectangle{Llx: 0, Lly: 0, Urx: 595, Ury: 842}
	doc := &model.Document{}
	for i := 0; i < 2; i++ {
		doc.Catalog.Pages.Kids = append(doc.Catalog.Pages.Kids,
			&model.PageObject{MediaBox: &box,
				Resources: &model.ResourcesDict{
					Font: map[model.Name]*model.FontDict{},
				}})
	}
	flat := doc.Catalog.Pages.Flatten()

	field := &model.FormFieldDict{
		FormFieldInheritable: model.FormFieldInheritable{
			FT: model.FormFieldText{},
			DA: "/Helv 10 Tf 0 g",
		},
	}
	field.T = "name"
	for i := range flat {
		w := &model.AnnotationDict{
			Subtype: model.AnnotationWidget{},
			BaseAnnotation: model.BaseAnnotation{
				Rect: model.Rectangle{Llx: 60, Lly: model.Fl(700 - float64(i*40)),
					Urx: 260, Ury: model.Fl(720 - float64(i*40))},
			},
		}
		field.Widgets = append(field.Widgets, model.FormFieldWidget{AnnotationDict: w})
		flat[i].Annots = append(flat[i].Annots, w)
	}
	doc.Catalog.AcroForm.Fields = append(doc.Catalog.AcroForm.Fields, field)
	doc.Catalog.AcroForm.DA = "/Helv 10 Tf 0 g"

	var buf bytes.Buffer
	if err := doc.Write(&buf, nil); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	return buf.Bytes()
}

// 3. The split changes the stored bytes, so it changes the sha — and the sha is
// what a saved drawing is keyed by. Worth pinning rather than leaving to be
// discovered: an operator who drew boxes on a bond form under the old build and
// re-uploads the same file now gets a document that is genuinely different, and
// the honest behaviour is a fresh drawing, not last week's boxes silently applied
// to a document whose field names have changed under them.
func TestDesignerASplitUploadIsADifferentDocument(t *testing.T) {
	ts, store := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)
	raw := sharedNameForm(t)

	// The "old build": the bytes as uploaded, stored without being split, with a
	// drawing saved against them.
	sha1, err := store.PutPDF(raw)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := designerPut(t, ts, token, sha1,
		`{"boxes":[{"name":"Agent","page":1,"kind":"text","x":60,"y":600,"w":200,"h":24}]}`); code != http.StatusOK {
		t.Fatalf("put layout: %d %v", code, body)
	}

	_, up2 := designerUploadPDF(t, ts, token, raw)
	sha2, _ := up2["sha"].(string)
	if sha1 == sha2 {
		t.Fatal("the split upload should be a different document than the unsplit one")
	}

	res, raw2 := designerGet(t, ts, token, "/api/v1/designer/"+sha2+"/layout")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("layout read: %d %s", res.StatusCode, raw2)
	}
	var back map[string]any
	if err := json.Unmarshal(raw2, &back); err != nil {
		t.Fatal(err)
	}
	if boxes, _ := back["boxes"].([]any); len(boxes) != 0 {
		t.Fatalf("a drawing saved against the unsplit bytes must not be served for the split ones: %v", back["boxes"])
	}

	// And the old drawing is not destroyed: the document it was drawn on is still
	// there, under the sha it was given.
	res, raw1 := designerGet(t, ts, token, "/api/v1/designer/"+sha1+"/layout")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("old layout read: %d %s", res.StatusCode, raw1)
	}
	if err := json.Unmarshal(raw1, &back); err != nil {
		t.Fatal(err)
	}
	if boxes, _ := back["boxes"].([]any); len(boxes) != 1 {
		t.Errorf("the earlier drawing should still be readable: %v", back["boxes"])
	}
}

// The designer dispatch is the one path that knows both the drawn boxes and the
// parties, so it is where the match between them is made: a box named for a
// party must reach that party's row, because that row is what the batch reads
// when it decides where to stamp.
//
// The named match is honoured before the positional one: "Ann Adamson" names
// party one exactly, and she must get that rectangle rather than whichever box
// reading order happens to hand her first. A signature on the wrong line of a
// form looks exactly like a signature on the right one, so the only way to catch
// it is to ask the row what it recorded.
func TestDesignerDispatchMatchesADrawnBoxToItsParty(t *testing.T) {
	ts, store := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)
	_, up := designerUploadPDF(t, ts, token, testTemplate(t))
	sha, _ := up["sha"].(string)

	boxes := `[{"name":"Vendor signature","page":1,"kind":"signature","x":60,"y":640,"w":180,"h":48},` +
		`{"name":"Ann Adamson","page":1,"kind":"signature","x":60,"y":560,"w":180,"h":48},` +
		`{"name":"Vendor name","page":1,"kind":"text","x":60,"y":520,"w":200,"h":22}]`
	if code, body := designerPut(t, ts, token, sha, `{"boxes":`+boxes+`}`); code != http.StatusOK {
		t.Fatalf("put layout: %d %v", code, body)
	}

	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for k, v := range map[string]string{
		"spec":    `{"subject":"Please sign","message":"The form is ready."}`,
		"parties": `[{"email":"ann@example.com","name":"Ann Adamson","order":1},{"email":"ben@example.com","name":"Ben Brandt","order":2}]`,
		"title":   "Drawn signature boxes",
	} {
		if err := w.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	code, out := designerPost(t, ts, token, "/api/v1/designer/"+sha+"/dispatch",
		&body, w.FormDataContentType())
	if code != http.StatusCreated {
		t.Fatalf("dispatch: %d %v", code, out)
	}
	env, _ := out["envelope"].(map[string]any)
	id, _ := env["id"].(string)
	if id == "" {
		t.Fatalf("dispatch returned no envelope id: %v", out)
	}

	parties, err := store.ListParties(context.Background(), id)
	if err != nil {
		t.Fatalf("list parties: %v", err)
	}
	if len(parties) != 2 {
		t.Fatalf("%d parties, want 2", len(parties))
	}
	if got := parties[0].SigField; got != "Ann Adamson" {
		t.Errorf("Ann Adamson's row records sig_field %q; a party whose box was drawn "+
			"for them must carry its name, or the batch stamps them in the default column", got)
	}
	// Ben names no box, and one box is still unused, so he takes it in reading
	// order rather than sharing Ann's rectangle. The positional pass is what
	// makes the feature work at all: boxes auto-named "Signature 1" and
	// "Signature 2" match no party, and without it every signature in such an
	// envelope lands in the default column on page 1 — the bug this fixes. What
	// must not happen is two parties in one box, which is what the named match
	// being honoured first protects against here.
	if got := parties[1].SigField; got != "Vendor signature" {
		t.Errorf("Ben Brandt's row records sig_field %q, want the unused box "+
			"\"Vendor signature\"; two parties stamped into one rectangle is one "+
			"illegible signature", got)
	}

	// The boxes are fields on the document the parties are sent, which is the
	// other half of the same fact: a party matched to a name that is not in the
	// PDF signs nowhere.
	res, raw := designerGet(t, ts, token, "/api/v1/envelopes/"+id+"/document")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("fetch envelope document: %d", res.StatusCode)
	}
	code2, ex := uploadForm(t, ts, token, raw, nil)
	if code2 != http.StatusOK {
		t.Fatalf("extract envelope document: %d %v", code2, ex)
	}
	names := map[string]bool{}
	if list, ok := ex["fields"].([]any); ok {
		for _, f := range list {
			if m, ok := f.(map[string]any); ok {
				names[fmt.Sprint(m["name"])] = true
			}
		}
	}
	for _, want := range []string{"Vendor signature", "Ann Adamson", "Vendor name"} {
		if !names[want] {
			t.Errorf("the envelope's document does not carry the drawn box %q; it has %v", want, names)
		}
	}
}
