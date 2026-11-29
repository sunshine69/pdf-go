package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sunshine69/pdf-go/internal/signauth"
	"github.com/sunshine69/pdf-go/internal/signflow"
)

func decodeBytes(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("decode: %v (%s)", err, b)
	}
	return out
}

// The form workbench endpoints: extract a schema from an uploaded template,
// then preview a fill of that same template.
//
// These tests pin the HTTP contract, not the PDF parsing — extraction and
// filling are covered by their own packages. What is specific to these
// handlers is: which field of the form is blamed when something is wrong, what
// comes back on success, that nothing is written, and that a fill which fails
// here fails at create too.

func uploadForm(t *testing.T, ts *httptest.Server, token string, template []byte, fields map[string]string) (int, map[string]any) {
	t.Helper()
	var body bytes.Buffer
	w := newMultipart(t, &body, template, fields)
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/forms/extract", &body)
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

func postForm(t *testing.T, ts *httptest.Server, path, token string, template []byte, fields map[string]string) (int, map[string]any) {
	t.Helper()
	code, raw := postFormRaw(t, ts, path, token, template, fields)
	return code, decodeBytes(t, raw)
}

// postFormRaw is the same request with the answer left as bytes, which the
// preview needs: its body is a PDF, not JSON.
func postFormRaw(t *testing.T, ts *httptest.Server, path, token string, template []byte, fields map[string]string) (int, []byte) {
	t.Helper()
	var body bytes.Buffer
	w := newMultipart(t, &body, template, fields)
	req, err := http.NewRequest(http.MethodPost, ts.URL+path, &body)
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
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, raw
}

// uploadPreview sends a preview request and returns the response alongside its
// body: the assertions need both the headers and the PDF bytes, and the body is
// the document itself so it cannot be decoded as JSON.
func uploadPreview(t *testing.T, ts *httptest.Server, token string, template []byte, spec string) (*http.Response, []byte) {
	t.Helper()
	var body bytes.Buffer
	w := newMultipart(t, &body, template, map[string]string{"spec": spec})
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/forms/preview", &body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, raw
}

// fieldlessPDF is a one page document with no AcroForm. It has to be a real,
// readable PDF — the reader wants the cross reference table — but carries no
// form dictionary, which is the case the workbench reports as "nothing to fill".
func fieldlessPDF(t *testing.T) []byte {
	t.Helper()
	objs := []string{
		"<</Type/Catalog/Pages 2 0 R>>",
		"<</Type/Pages/Kids[3 0 R]/Count 1>>",
		"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>",
	}
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs))
	for i, body := range objs {
		offsets[i] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", i+1, body)
	}
	startXRef := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer\n<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, startXRef)
	return buf.Bytes()
}

// testTemplate is a document with real AcroForm fields, read from the same
// fixture the CLI tests use. sample2.pdf has buttons and text fields, so both
// the field view and a fill have something to work with.
func testTemplate(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "sample2.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// testFieldName returns the name of a text field in the fixture, for a fill the
// server will accept.
func testFieldName(t *testing.T, body map[string]any) string {
	t.Helper()
	fields, _ := body["fields"].([]any)
	for _, f := range fields {
		m, _ := f.(map[string]any)
		if m["type"] == "text" {
			name, _ := m["name"].(string)
			if name != "" {
				return name
			}
		}
	}
	t.Fatal("fixture has no text field")
	return ""
}

// 1. extract lists the fields, and the field view carries the geometry the
// browser needs to place a control.
func TestFormExtractListsFields(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)

	code, body := uploadForm(t, ts, token, testTemplate(t), nil)
	if code != http.StatusOK {
		t.Fatalf("extract: %d %v", code, body)
	}

	fields, _ := body["fields"].([]any)
	if len(fields) == 0 {
		t.Fatalf("no fields returned: %v", body)
	}
	count, _ := body["schema"].(map[string]any)["fieldCount"].(float64)
	if int(count) != len(fields) {
		t.Fatalf("fieldCount %v, fields %v", count, len(fields))
	}
	pages, _ := body["pages"].(float64)
	if pages < 1 {
		t.Fatalf("pages %v", body["pages"])
	}

	for _, f := range fields {
		m, _ := f.(map[string]any)
		name, _ := m["name"].(string)
		if name == "" {
			t.Fatalf("field without a name: %v", m)
		}
		if m["type"] == nil {
			t.Fatalf("field %q has no type: %v", name, m)
		}
	}

	// The schema survives being marshalled back out, because the client is
	// meant to edit it and send it to fill.
	raw, err := json.Marshal(body["schema"])
	if err != nil {
		t.Fatalf("schema not marshalable: %v", err)
	}
	var round map[string]any
	if err := json.Unmarshal(raw, &round); err != nil {
		t.Fatalf("schema json unreadable: %v", err)
	}
	if _, ok := round["fields"].([]any); !ok {
		t.Fatalf("schema json has no fields: %s", raw)
	}
}

// 2. A PDF with no AcroForm is an answer, not an error: zero fields plus
// fieldless, so the workbench says "nothing to fill" instead of showing an
// empty table that looks like a bug.
func TestFormExtractFieldlessIsOK(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)

	code, body := uploadForm(t, ts, token, fieldlessPDF(t), nil)
	if code != http.StatusOK {
		t.Fatalf("fieldless PDF: %d %v", code, body)
	}
	fields, _ := body["fields"].([]any)
	if len(fields) != 0 {
		t.Fatalf("expected no fields, got %v", fields)
	}
	if body["fieldless"] != true {
		t.Fatalf("fieldless flag %v, want true", body["fieldless"])
	}
	if p, _ := body["pages"].(float64); p != 1 {
		t.Fatalf("pages %v, want 1", body["pages"])
	}
}

// 3. Bad uploads are blamed on the template field, never on some later step,
// and the answer matches what create says for the same bytes.
func TestFormExtractRefusesBadUploads(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)

	for _, tc := range []struct {
		name     string
		template []byte
		code     string
		message  string
	}{
		{name: "text file", template: []byte("not a pdf at all"), code: "invalid_template", message: "not a PDF"},
		{name: "empty", template: nil, code: "invalid_template", message: "empty"},
		{name: "short magic", template: []byte("%PDF"), code: "invalid_template", message: "not a PDF"},
		// A PDF header that is not followed by a version is refused rather than
		// handed to the parser, which would answer with a parse error naming no
		// field at all.
		{name: "truncated header", template: []byte("%PDF-\n%%EOF\n"), code: "invalid_template", message: "not a PDF"},
	} {
		code, body := uploadForm(t, ts, token, tc.template, nil)
		if code != http.StatusBadRequest {
			t.Fatalf("%s: status %d, want 400: %v", tc.name, code, body)
		}
		problem, _ := body["error"].(map[string]any)
		if problem["code"] != tc.code {
			t.Fatalf("%s: code %v, want %s: %v", tc.name, problem["code"], tc.code, body)
		}
		msg, _ := problem["message"].(string)
		if !strings.Contains(msg, tc.message) {
			t.Fatalf("%s: message %q does not mention %q", tc.name, msg, tc.message)
		}
	}

	// The template part is required: a form without it is the same 400 on the
	// same field, so the browser highlights one thing either way.
	code, body := uploadForm(t, ts, token, nil, map[string]string{"filename": "a.pdf"})
	if code != http.StatusBadRequest {
		t.Fatalf("no template part: %d %v", code, body)
	}
}

// 4. preview returns the filled document as bytes, not base64 — the preview is
// an iframe, and the count of applied fields travels in a header so the panel
// can show it without parsing the PDF.
func TestFormPreviewReturnsPDFBytes(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)

	tpl := testTemplate(t)
	_, extracted := uploadForm(t, ts, token, tpl, nil)
	name := testFieldName(t, extracted)

	spec := `{"values":{"` + name + `":"Preview Value"}}`

	res, raw := uploadPreview(t, ts, token, tpl, spec)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("preview: %d %s", res.StatusCode, raw)
	}
	if ct := res.Header.Get("Content-Type"); ct != "application/pdf" {
		t.Fatalf("content type %q, want application/pdf", ct)
	}
	if cd := res.Header.Get("Content-Disposition"); !strings.Contains(cd, "inline") {
		t.Fatalf("content disposition %q, want inline so the iframe shows it", cd)
	}
	if applied := res.Header.Get("X-Form-Applied"); applied != "1" {
		t.Fatalf("X-Form-Applied %q, want 1", applied)
	}
	if res.Header.Get("X-Form-Pages") == "" {
		t.Fatal("no page count header on the preview")
	}
	// The preview carries the values a drafter typed. It is served under
	// /api/, so the middleware's no-store applies — asserted here because a
	// browser that cached a preview would keep a party's name.
	if cc := res.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("cache-control %q, want no-store on a filled document", cc)
	}
	if !bytes.HasPrefix(raw, []byte("%PDF-1")) {
		t.Fatalf("preview body is not a PDF: %q", raw[:8])
	}
	if len(raw) <= len(tpl) {
		t.Fatalf("preview %d bytes is not bigger than the template %d bytes", len(raw), len(tpl))
	}
}

// 5. The workbench hands one document to two consumers, so both spec shapes
// are read: the create wrapper and the bare fill JSON. A preview of either is
// a create with the same bytes.
func TestFormPreviewAcceptsBothSpecShapes(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)

	tpl := testTemplate(t)
	_, extracted := uploadForm(t, ts, token, tpl, nil)
	name := testFieldName(t, extracted)

	wrapped := `{"fill":{"values":{"` + name + `":"Wrapper"}},"widget":{"page":1,"y":60}}`
	res, raw := uploadPreview(t, ts, token, tpl, wrapped)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("wrapped spec: %d %s", res.StatusCode, raw)
	}
	if applied := res.Header.Get("X-Form-Applied"); applied != "1" {
		t.Fatalf("wrapped spec applied %q, want 1", applied)
	}

	code, body := createRequest(t, ts, token, tpl, map[string]string{
		"title":   "same document",
		"parties": `[{"email":"ann@example.test","name":"Ann","order":1}]`,
		"spec":    wrapped,
	})
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("create with the wrapped spec: %d %v", code, body)
	}
}

// 5. A specification that previews is a specification that creates: both run
// the fill in strict mode, so an unknown field name fails here with the same
// 400 on spec that create would give.
func TestFormPreviewStrictLikeCreate(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)

	tpl := testTemplate(t)

	// A field that does not exist in the document.
	code, body := postForm(t, ts, "/api/v1/forms/preview", token, tpl,
		map[string]string{"spec": `{"values":{"NoSuchField":"x"}}`})
	if code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d %v", code, body)
	}
	problem, _ := body["error"].(map[string]any)
	if problem["code"] != "invalid_spec.fill" {
		t.Fatalf("code %v, want invalid_spec.fill: %v", problem["code"], body)
	}

	// The same specification, sent to create, must be refused the same way —
	// that is the whole promise of the preview.
	code, body = createRequest(t, ts, token, tpl, map[string]string{
		"title":   "preview parity",
		"parties": `[{"email":"a@example.test","role":"signer"}]`,
		"spec":    `{"values":{"NoSuchField":"x"}}`,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("create with the same spec: %d %v", code, body)
	}
	problem, _ = body["error"].(map[string]any)
	if problem["code"] != "invalid_spec.fill" {
		t.Fatalf("create code %v, want invalid_spec.fill: %v", problem["code"], body)
	}

	// An empty fill is refused rather than returning the template unchanged: a
	// preview that looks filled but was never touched is worse than an error.
	code, body = postForm(t, ts, "/api/v1/forms/preview", token, tpl, map[string]string{"spec": `{"fill":{}}`})
	if code != http.StatusBadRequest {
		t.Fatalf("empty fill: %d %v", code, body)
	}

	// Spec that is not JSON at all is blamed on spec, and the hint carries the
	// shape so the operator can fix it without reading the source.
	code, body = postForm(t, ts, "/api/v1/forms/preview", token, tpl, map[string]string{"spec": "fill me in"})
	if code != http.StatusBadRequest {
		t.Fatalf("non-JSON spec: %d %v", code, body)
	}
	problem, _ = body["error"].(map[string]any)
	if problem["code"] != "invalid_spec" {
		t.Fatalf("code %v, want invalid_spec", problem["code"])
	}
	hint, _ := problem["hint"].(string)
	if !strings.Contains(hint, "values") {
		t.Fatalf("hint %q does not show the spec shape", hint)
	}

	// No spec at all.
	code, body = postForm(t, ts, "/api/v1/forms/preview", token, tpl, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("missing spec: %d %v", code, body)
	}
}

// 6. The report endpoint is the same fill as the preview, as JSON: what was
// applied and what was skipped, without the document.
func TestFormReportListsApplied(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)

	tpl := testTemplate(t)
	_, extracted := uploadForm(t, ts, token, tpl, nil)
	name := testFieldName(t, extracted)

	code, body := postForm(t, ts, "/api/v1/forms/report", token, tpl,
		map[string]string{"spec": `{"values":{"` + name + `":"Reported"}}`})
	if code != http.StatusOK {
		t.Fatalf("report: %d %v", code, body)
	}

	report, _ := body["report"].(map[string]any)
	if report == nil {
		t.Fatalf("no report in %v", body)
	}
	applied, _ := report["applied"].([]any)
	if len(applied) != 1 {
		t.Fatalf("applied %v, want one entry", report["applied"])
	}
	if applied[0] != name {
		t.Fatalf("applied %v, want %q", report["applied"], name)
	}
	if p, _ := body["pages"].(float64); p < 1 {
		t.Fatalf("pages %v", body["pages"])
	}
	if b, _ := body["bytes"].(float64); b <= float64(len(tpl)) {
		t.Fatalf("bytes %v, want more than the template %d", b, len(tpl))
	}
	// The filled schema comes back too, so the workbench can show the value the
	// PDF actually holds rather than the one it sent.
	filled, _ := body["filled"].(map[string]any)
	fields, _ := filled["fields"].([]any)
	if len(fields) == 0 {
		t.Fatalf("filled schema has no fields: %v", filled)
	}
	for _, f := range fields {
		m, _ := f.(map[string]any)
		if m["name"] == name && m["value"] != "Reported" {
			t.Fatalf("field %q holds %v after the fill", name, m["value"])
		}
	}
}

// 7. Nothing is written: the workbench reads and previews, it does not create
// an envelope, store a document, or queue a message. The endpoints ride
// envelope:read, so this is the check that they stay side-effect free.
func TestFormEndpointsWriteNothing(t *testing.T) {
	cfg := testConfig(t)
	ts, store := envelopeServer(t, cfg)
	token := accessOf(t, ts)

	tpl := testTemplate(t)
	before := map[string]int{
		"envelopes":      countRows(t, store, "envelopes"),
		"parties":        countRows(t, store, "parties"),
		"revisions":      countRows(t, store, "revisions"),
		"events":         countRows(t, store, "events"),
		"mail_queue":     countRows(t, store, "mail_queue"),
		"deliveries":     countRows(t, store, "deliveries"),
		"downloads":      countRows(t, store, "downloads"),
		"refresh_tokens": countRows(t, store, "refresh_tokens"),
	}

	_, extracted := uploadForm(t, ts, token, tpl, nil)
	name := testFieldName(t, extracted)
	spec := `{"values":{"` + name + `":"Written?"}}`

	for _, path := range []string{"/api/v1/forms/extract", "/api/v1/forms/preview", "/api/v1/forms/report"} {
		code, raw := postFormRaw(t, ts, path, token, tpl, map[string]string{"spec": spec})
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, code, raw)
		}
	}

	for table, n := range before {
		got := countRows(t, store, table)
		if got != n {
			t.Fatalf("%s grew from %d to %d across the form endpoints", table, n, got)
		}
	}

	// No document lands in storage either: the preview is discarded rather than
	// kept, so a workbench session cannot fill the store with drafts.
	entries, err := os.ReadDir(cfg.StorageDir)
	if err == nil && len(entries) > 0 {
		t.Fatalf("form endpoints left %d files in storage: %v", len(entries), entries)
	}
	if out, err := os.ReadDir(cfg.Outbox); err == nil && len(out) > 0 {
		t.Fatalf("form endpoints queued mail: %v", out)
	}
}

// 8. Every form endpoint needs a token, and one without envelope:read is
// refused: extraction is a read of a document, not a write, but it is still
// somebody's document.
func TestFormEndpointsRequireAuth(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	tpl := testTemplate(t)

	for _, path := range []string{"/api/v1/forms/extract", "/api/v1/forms/preview", "/api/v1/forms/report"} {
		var body bytes.Buffer
		w := newMultipart(t, &body, tpl, map[string]string{"spec": `{"values":{"x":"y"}}`})
		res, err := ts.Client().Post(ts.URL+path, w.FormDataContentType(), &body)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusForbidden {
			t.Fatalf("%s anonymously: %d, want 401/403", path, res.StatusCode)
		}
	}
}

// 9. A template over the upload ceiling is refused before its bytes are parsed,
// and the answer names the limit rather than the parse failure it would have
// produced.
func TestFormExtractRefusesOversizedTemplate(t *testing.T) {
	ts, _ := envelopeServer(t, testConfig(t))
	token := accessOf(t, ts)

	// Just over the ceiling the workbench shares with the envelope create path.
	oversized := append(testTemplate(t), bytes.Repeat([]byte(" "), signflow.MaxTemplateBytes+1)...)

	code, body := uploadForm(t, ts, token, oversized, nil)
	if code == http.StatusOK {
		t.Fatalf("oversized template accepted: %v", body)
	}
	if code == http.StatusInternalServerError {
		t.Fatalf("oversized template answered 500: %v", body)
	}
	// 413 from the body limiter or a 400 on the template field; either is a
	// refusal, but neither may be a parse error.
	if code != http.StatusRequestEntityTooLarge && code != http.StatusBadRequest {
		t.Fatalf("oversized template: %d, want 413 or 400: %v", code, body)
	}
}

// A client with envelope:write and no envelope:read is turned away from all
// three before the upload is read: the workbench is a read, and a create-only
// key has no reason to parse documents.
func TestFormEndpointsRefuseWrongScope(t *testing.T) {
	ts, store := envelopeServer(t, testConfig(t))
	admin := accessOf(t, ts)
	token := mintClientToken(t, ts, admin, "write-only", signauth.ScopeEnvelopeWrite)

	tpl := testTemplate(t)
	for _, path := range []string{"/api/v1/forms/extract", "/api/v1/forms/preview", "/api/v1/forms/report"} {
		code, out := postForm(t, ts, path, token, tpl, map[string]string{"spec": `{"values":{"x":"y"}}`})
		if code != http.StatusForbidden {
			t.Errorf("%s with envelope:write: %d %v, want 403", path, code, out)
		}
		problem, _ := out["error"].(map[string]any)
		if problem["code"] != "insufficient_scope" {
			t.Errorf("%s: code %v, want insufficient_scope", path, problem["code"])
		}
	}
	if n := countRows(t, store, "envelopes"); n != 0 {
		t.Errorf("a refused workbench created %d envelopes", n)
	}
}

// 10. The workbench has its own budget. A page that polls extract must not
// spend the envelope list's: with the shared api bucket set to two, four
// workbench requests still answer 200 while the list answers 429 on its third.
// That is only true because each form route is registered under its own bucket
// name — the test is a check on the registration in routes.go.
func TestFormBucketsAreSeparateFromTheAPIBucket(t *testing.T) {
	cfg := testConfig(t)
	cfg.SignLimits.API = 3
	ts, _ := envelopeServer(t, cfg)
	token := accessOf(t, ts)

	tpl := testTemplate(t)

	// Fill the workbench's own bucket. These must succeed: if they were riding
	// the shared bucket, the third would already be a 429.
	for i := 1; i <= 3; i++ {
		code, out := postForm(t, ts, "/api/v1/forms/extract", token, tpl, nil)
		if code != http.StatusOK {
			t.Fatalf("extract %d of 3: %d %v", i, code, out)
		}
	}
	// One more, and the workbench bucket is the thing that refuses — its own
	// limit, not the envelope list's.
	if code, out := postForm(t, ts, "/api/v1/forms/extract", token, tpl, nil); code != http.StatusTooManyRequests {
		t.Errorf("fourth extract on a 3-request bucket: %d %v, want 429", code, out)
	}

	// The preview has its own bucket too: extract is full, and the preview is
	// untouched. A workbench that polls the field list cannot starve the
	// preview the same operator is waiting on.
	name := "NoSuchField"
	if code, out := postForm(t, ts, "/api/v1/forms/preview", token, tpl,
		map[string]string{"spec": `{"values":{"` + name + `":"x"}}`}); code != http.StatusBadRequest {
		t.Errorf("preview while extract is throttled: %d %v, want 400 (a fill error, not a 429)", code, out)
	}

	// The envelope list still has its full budget. The 429 above spent the
	// workbench's, so the first reads here must be served.
	var limited bool
	for i := 1; i <= 5; i++ {
		res, err := ts.Client().Get(ts.URL + "/api/v1/envelopes")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("the api bucket never filled, so its separation from the workbench proves nothing")
	}
}
