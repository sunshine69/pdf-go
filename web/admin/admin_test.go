package admin

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/sunshine69/pdf-go/web"
)

// The rules of docs/steps/09-admin-ui.md that can be checked without a browser
// are asserted here, the same way web/spa asserts the signer app's rules. The
// admin app is the one that holds the operator's token, so the rules that
// matter most are the ones about where that token may live.

// functionBody returns one function's text, from its header to the column-zero
// brace that closes it. The assertions about where a statement lives use this
// rather than the whole file, so releasing a blob URL cannot be confused with
// releasing the bytes read to draw it.
func functionBody(t *testing.T, src, header string) string {
	t.Helper()
	i := strings.Index(src, header)
	if i < 0 {
		t.Fatalf("no %s in the app", header)
	}
	end := regexp.MustCompile("(?m)^}").FindStringIndex(src[i:])
	if end == nil {
		t.Fatalf("%s is never closed", header)
	}
	return src[i : i+end[0]]
}

func mustRead(t *testing.T, name string) string {
	t.Helper()
	b, err := fs.ReadFile(web.SPA("admin"), name)
	if err != nil {
		t.Fatalf("read embedded %q: %v", name, err)
	}
	return string(b)
}

func TestAdminFilesExist(t *testing.T) {
	fsys := web.SPA("admin")
	if fsys == nil {
		t.Fatal("web.SPA(\"admin\") returned nil; the files are not embedded")
	}
	for _, name := range []string{"index.html", "app.js", "app.css"} {
		if _, err := fs.ReadFile(fsys, name); err != nil {
			t.Fatalf("embedded file %q: %v", name, err)
		}
	}
}

// Acceptance 8: no external URL anywhere in the admin app. Every request the
// page makes is a relative path, so there is nowhere for a token to be sent.
func TestAdminNoExternalURLs(t *testing.T) {
	re := regexp.MustCompile(`https?://`)
	for _, name := range []string{"index.html", "app.js", "app.css"} {
		b := mustRead(t, name)
		if re.MatchString(b) {
			t.Fatalf("%s contains an external http(s) URL", name)
		}
	}
}

// Acceptance 8: no innerHTML, no localStorage. The token is a variable in a
// closure, so a page reload loses it; nothing the server returns is ever
// parsed as markup.
func TestAdminAppJSConstraints(t *testing.T) {
	b := mustRead(t, "app.js")
	for _, banned := range []string{"innerHTML", "localStorage", "sessionStorage", "eval(", "document.cookie"} {
		if strings.Contains(b, banned) {
			t.Fatalf("app.js contains %q; it must not", banned)
		}
	}
}

func TestAdminAppJSUsesTextContent(t *testing.T) {
	b := mustRead(t, "app.js")
	if !strings.Contains(b, "textContent") {
		t.Fatal("app.js contains no textContent; server data is being injected as HTML")
	}
}

// index.html points at the embedded assets and loads no third-party script.
func TestAdminIndexPointsToAssets(t *testing.T) {
	b := mustRead(t, "index.html")
	for _, want := range []string{`href="/assets/admin/app.css"`, `src="/assets/admin/app.js"`} {
		if !strings.Contains(b, want) {
			t.Fatalf("index.html does not contain %q", want)
		}
	}
	if strings.Contains(b, "<script src=\"http") {
		t.Fatal("index.html loads a script from outside the service")
	}
}

// The dashboard polls stats on a 30-second timer and stops when the tab is
// hidden: a hidden dashboard is not being read, and the poll is a query.
func TestAdminPollsStatsWithVisibilityCheck(t *testing.T) {
	b := mustRead(t, "app.js")
	if !strings.Contains(b, "30000") {
		t.Fatal("the dashboard does not poll on a 30-second timer")
	}
	if !strings.Contains(b, "visibilityState") {
		t.Fatal("the poll does not stop when the tab is hidden")
	}
}

// The 30s poll belongs to the dashboard alone. Every view tears down the page
// through shell()/clear(), so a tick that fires while some other view is on
// screen wipes that view and throws the operator back to the stats page — the
// envelope detail did exactly this a few seconds after "open". Two things keep
// that from happening: the timer callback checks it is still on the dashboard,
// and shell() disarms the timer on entry to any view.
func TestAdminPollStaysOnDashboard(t *testing.T) {
	b := mustRead(t, "app.js")
	// The callback is gated on the current view, not just tab visibility.
	if !regexp.MustCompile(`if \(view === "/" &&`).MatchString(b) {
		t.Fatal(`the poll does not check it is still on the dashboard before rebuilding the page`)
	}
	// shell() runs for every view and must disarm the timer, so a tick cannot
	// be left armed while the operator is on the detail page or a form.
	shell := regexp.MustCompile(`(?s)function shell\(title, path\) \{.*?\n\}`).FindString(b)
	if shell == "" {
		t.Fatal("cannot find shell() to check it disarms the poll")
	}
	if !strings.Contains(shell, "clearInterval(pollTimer)") {
		t.Fatal("shell() does not clear pollTimer, so a non-dashboard view can be wiped by a stray tick")
	}
}

// Every fetch carries same-origin credentials and the token in a header only.
func TestAdminFetchesUseSameOrigin(t *testing.T) {
	b := mustRead(t, "app.js")
	if !strings.Contains(b, `"same-origin"`) {
		t.Fatal(`app.js fetches without credentials:"same-origin"`)
	}
	if !strings.Contains(b, "Bearer ") {
		t.Fatal("app.js does not send the access token as a bearer header")
	}
	if !strings.Contains(b, "20000") {
		t.Fatal("app.js has no 20-second timeout constant")
	}
}

// The machine client key appears once, in a <pre>, labelled as a one-time
// secret. A UI that re-renders the key from the list would leak it.
func TestAdminKeyShownOnce(t *testing.T) {
	b := mustRead(t, "app.js")
	if !strings.Contains(b, "This is the only time it is shown") {
		t.Fatal("the client key is not labelled as shown once")
	}
	if !strings.Contains(b, `el("pre"`) {
		t.Fatal("the client key is not rendered in a <pre>")
	}
}

// The actions the detail page must offer. Each is a call the operator makes
// from the envelope, not from a search box.
//
// There is no /remind here on purpose. It is the same call as /send now, and
// two buttons that mail the same people with the same links is how operators
// ended up guessing which one worked after a restart.
func TestAdminDetailActionsExist(t *testing.T) {
	b := mustRead(t, "app.js")
	for _, want := range []string{"/send", "/reissue", "/sign", "/cancel", "/audit.zip", "/document"} {
		if !strings.Contains(b, want) {
			t.Fatalf("app.js has no action for %s", want)
		}
	}
	if !strings.Contains(b, "/admin/settings") {
		t.Fatal("app.js has no settings page")
	}
	if !strings.Contains(b, "/admin/events") {
		t.Fatal("app.js does not show the audit log")
	}
}

// app.js body of one function, for asserting what a function does rather than
// what some other function with the same words in it does. The match stops at
// the first column-zero brace, which is the end of the body because every
// nested block in this file is indented.
func fnBody(t *testing.T, b, name string) string {
	t.Helper()
	fn := regexp.MustCompile(`(?s)function ` + name + `\(.*?\n\}`).FindString(b)
	if fn == "" {
		t.Fatalf("cannot find %s() in app.js", name)
	}
	return fn
}

// The three read links on the envelope page (/document, /report, /audit.zip)
// answer some seconds after the click, because the archive is assembled and the
// report re-verifies the signatures on demand. They did present an answer, but
// they presented it by splicing a fresh "Open/Save" row into the top of the
// page and removing nothing — so a click looked like it had done nothing, and
// had in fact added another row. Three clicks left three rows; clicking all
// morning left the page full of them, each pointing at a stale copy of the same
// file. The rules that keep it to one:
//
//   - the answer goes into a <dialog> opened with showModal(), so it lands in
//     front of the operator instead of above or below whatever they scrolled to;
//   - the open dialog is closed and removed before the next one is built, so
//     any number of clicks leaves exactly one thing on screen;
//   - the blob URL is revoked when the dialog goes, so replacing a dialog does
//     not keep every PDF and archive fetched this session in memory;
//   - the control reports that it is fetching, which is what a slow link needed
//     in the first place: a click that changes nothing looks like a link that
//     does nothing.
func TestAdminResultOpensOneDialog(t *testing.T) {
	b := mustRead(t, "app.js")

	dlg := fnBody(t, b, "showResultDialog")
	for _, want := range []string{`el("dialog"`, "showModal(", "closeResultDialog()", "resultDialog = dl"} {
		if !strings.Contains(dlg, want) {
			t.Fatalf("showResultDialog() does not contain %s", want)
		}
	}
	// The assignment is the registration: without it there is no open dialog
	// for the next click to find, closeResultDialog() closes nothing, and the
	// boxes stack two deep — which is the same bug with a nicer backdrop. It
	// was caught by clicking one link twice, not by reading the code.
	if strings.Index(dlg, "resultDialog = dl") > strings.Index(dlg, "showModal(") {
		t.Fatal("showResultDialog() opens the dialog before registering it, so its close listener cannot recognise it")
	}
	// Replaced, not stacked: the teardown has to run before the new dialog
	// exists, not after — a dialog opened on top of the last one is a wall of
	// dialogs, which is the bug in a slightly nicer costume.
	if strings.Index(dlg, "closeResultDialog()") > strings.Index(dlg, `el("dialog"`) {
		t.Fatal("showResultDialog() builds its dialog before closing the open one, so dialogs stack up")
	}

	drop := fnBody(t, b, "dropResultDialog")
	for _, want := range []string{"revokeObjectURL", ".remove()"} {
		if !strings.Contains(drop, want) {
			t.Fatalf("dropResultDialog() does not contain %s", want)
		}
	}

	// The answer must not also be spliced into the page: the dialog is the
	// single place it goes.
	if strings.Contains(b, "insertBefore(row") {
		t.Fatal(`app.js still splices a result row into the page, which is where the pile of buttons came from`)
	}

	link := fnBody(t, b, "apiLink")
	if !strings.Contains(link, "Fetching") {
		t.Fatal("a read link gives no sign it is fetching, so a slow answer reads as a dead link")
	}

	// Navigating away takes the dialog with it: it is modal, and a dialog over
	// a page that has been replaced describes an envelope the operator has left.
	if !strings.Contains(fnBody(t, b, "clear"), "closeResultDialog()") {
		t.Fatal("clear() leaves the result dialog open across a route change")
	}
}

// A cancel needs a reason, and the page says so instead of sending an empty
// body that the server would refuse.
func TestAdminCancelRequiresReason(t *testing.T) {
	b := mustRead(t, "app.js")
	if !strings.Contains(b, "reason") {
		t.Fatal("the cancel action does not collect a reason")
	}
}

func TestAdminCSSNoExternals(t *testing.T) {
	b := mustRead(t, "app.css")
	if strings.Contains(b, "@import") {
		t.Fatal("app.css contains an @import")
	}
	if regexp.MustCompile(`url\(["']?https?://`).MatchString(b) {
		t.Fatal("app.css references an external url()")
	}
}

// The form workbench page: what the panel may and may not do. These are the
// rules docs/steps/15-form-workbench.md §6 states, checked against the source
// the way every other admin rule is.
func TestAdminWorkbenchCallsTheThreeRoutes(t *testing.T) {
	b := mustRead(t, "app.js")
	for _, want := range []string{"/forms/extract", "/forms/preview", "/forms/report"} {
		if !strings.Contains(b, want) {
			t.Fatalf("app.js never calls %s", want)
		}
	}
	if !strings.Contains(b, "FormData") || !strings.Contains(b, `append("template"`) {
		t.Fatal("the workbench does not upload the template as multipart")
	}
}

// The preview is a frame over a blob URL, and the blob is released when the
// view is left: a page that previews ten documents must hold one document, not
// ten.
func TestAdminWorkbenchPreviewIsABlobFrame(t *testing.T) {
	b := mustRead(t, "app.js")
	for _, want := range []string{"URL.createObjectURL", `el("iframe")`, "URL.revokeObjectURL"} {
		if !strings.Contains(b, want) {
			t.Fatalf("app.js is missing %s; the preview is not a released blob frame", want)
		}
	}
	if strings.Contains(b, "previewURL = URL.createObjectURL") &&
		strings.Count(b, "dropPreview()") < 2 {
		t.Fatal("the preview URL is not dropped before being replaced")
	}
}

// A radio's value goes under the group name, not the widget name: the PDF
// writes the group's /V, and a value keyed to Group11.1 leaves the group empty
// in every viewer.
func TestAdminWorkbenchRadioSendsGroupName(t *testing.T) {
	b := mustRead(t, "app.js")
	if !strings.Contains(b, "dataset.group") {
		t.Fatal("no group name is recorded for a radio widget")
	}
	if !strings.Contains(b, "c.dataset.group || name") {
		t.Fatal("the collected value is not keyed to the radio group")
	}
}

// The upload is checked locally before 20 MB crosses the wire, on the same six
// bytes formsrv.IsPDF checks.
func TestAdminWorkbenchChecksThePDFHeaderLocally(t *testing.T) {
	b := mustRead(t, "app.js")
	if !strings.Contains(b, `%PDF-1`) {
		t.Fatal("app.js does not check the %PDF-1 header before uploading")
	}
}

// Nothing from the extract answer is injected as markup; the field rows are
// built with textContent, which TestAdminAppJSConstraints already enforces
// globally. What is worth pinning here is the frame's own policy: CSPAdmin must
// allow a blob frame, or the workbench preview is blocked by the browser.
func TestAdminWorkbenchCSPFramesOnlyItsOwnBlob(t *testing.T) {
	for _, want := range []string{"frame-src 'self' blob:", "frame-ancestors 'none'"} {
		if !strings.Contains(web.CSPAdmin, want) {
			t.Fatalf("CSPAdmin missing %q", want)
		}
	}
	if strings.Contains(web.CSPAdmin, "frame-src *") || strings.Contains(web.CSPAdmin, "blob: http") {
		t.Fatalf("CSPAdmin frames a remote document: %q", web.CSPAdmin)
	}
}

// The drawn overlay replaces the frame for both views, so the bytes it draws from
// have to outlive the preview answer: dropPreview releases the blob URL and must
// not touch the bytes the pages read or the open document. An earlier version
// nulled them there, which made the filled view quietly redraw the template.
func TestAdminWorkbenchHoldsBytesAcrossThePreview(t *testing.T) {
	b := mustRead(t, "app.js")
	for _, want := range []string{"templateBytes = new Uint8Array", "filledBytes = new Uint8Array"} {
		if !strings.Contains(b, want) {
			t.Fatalf("app.js never takes %s, so the overlay has nothing to draw", want)
		}
	}
	frame := functionBody(t, b, "function dropPreviewFrame(")
	if strings.Contains(frame, "filledBytes = null") || strings.Contains(frame, "templateBytes = null") {
		t.Fatal("the frame release drops the bytes: the filled view falls back to the template")
	}
	if strings.Count(b, "dropPreviewFrame()") < 2 {
		t.Fatal("the previous frame is not released before the next one is put in")
	}
	if !strings.Contains(functionBody(t, b, "function dropPreview("), "templateBytes = null") {
		t.Fatal("leaving the view keeps the held bytes")
	}
}

// The pages are pdf.js's own: the vendored viewer sheet, the annotation layer, and
// the worker, all served from /assets rather than a CDN.
func TestAdminWorkbenchDrawsWithTheVendoredPDFJS(t *testing.T) {
	for _, f := range []string{"vendor/pdfjs/build/pdf.min.mjs", "vendor/pdfjs/build/pdf.worker.min.mjs",
		"vendor/pdfjs/web/pdf_viewer.css"} {
		if _, err := fs.ReadFile(web.SPA("admin"), f); err != nil {
			t.Fatalf("%s is missing: the overlay cannot draw offline", f)
		}
	}
	b := mustRead(t, "app.js")
	for _, want := range []string{"AnnotationLayerBuilder", "annotationLayer", "getDocument", "pdf.worker.min.mjs"} {
		if !strings.Contains(b, want) {
			t.Fatalf("app.js is missing %s; the pages are not drawn by pdf.js", want)
		}
	}
	if strings.Contains(b, "unpkg.com") || strings.Contains(b, "cdnjs") {
		t.Fatal("the overlay loads pdf.js from a remote host")
	}
}

// The meta line under the pages prints the version the loaded module reports, and
// the docs pin 6.5.438. Both halves have to agree: a vendored tree swapped under
// the same three file names changes nothing the other tests can see, and the only
// thing that would differ is what the page says it drew.
func TestAdminWorkbenchPinsTheServedPDFJSVersion(t *testing.T) {
	b := mustRead(t, "app.js")
	m := regexp.MustCompile(`const PDFJS_VERSION = "([^"]+)"`).FindStringSubmatch(b)
	if m == nil {
		t.Fatal("app.js has no PDFJS_VERSION constant to compare the build against")
	}
	v := m[1]
	build, err := fs.ReadFile(web.SPA("admin"), "vendor/pdfjs/build/pdf.min.mjs")
	if err != nil {
		t.Fatalf("read the vendored build: %v", err)
	}
	// The build stamps its version into the worker handshake, so the string the
	// browser compares is in the bytes being served.
	if !strings.Contains(string(build), `apiVersion:"`+v+`"`) {
		t.Fatalf("app.js names pdf.js %s but the served build reports something else", v)
	}
	worker, err := fs.ReadFile(web.SPA("admin"), "vendor/pdfjs/build/pdf.worker.min.mjs")
	if err != nil {
		t.Fatalf("read the vendored worker: %v", err)
	}
	if !strings.Contains(string(worker), v) {
		t.Fatalf("the served worker is not pdf.js %s; a mismatched worker is a runtime error", v)
	}
}

// Typing on a page and typing in the list are the same edit: the list answers to
// the page and the page answers to the list, or the operator has two answers per
// field and only one of them is sent.
func TestAdminWorkbenchKeepsPageAndListInStep(t *testing.T) {
	b := mustRead(t, "app.js")
	for _, want := range []string{"function wirePageToList(", "function syncPageFromList(", "function writeControl("} {
		if !strings.Contains(b, want) {
			t.Fatalf("app.js is missing %s; one direction of the page/list sync is absent", want)
		}
	}
	// Both directions are actually called, not just defined.
	if strings.Count(b, "syncPageFromList()") < 2 {
		t.Fatal("the list never pushes its values onto the page")
	}
	if !strings.Contains(b, "wirePageToList()") {
		t.Fatal("the page's edits are never read back into the list")
	}
}

// The filled pages show what the answer holds rather than what the template
// shipped, and say so when the file cannot account for a mark: a radio group's
// selection lives on the group, and this library's fill writes the group's value
// without giving each widget a state to be matched to. The mark is on the canvas;
// the widgets cannot show it, and the page has to admit it instead of leaving a
// row of empty circles under a filled document.
func TestAdminWorkbenchFilledPagesShowTheAnswer(t *testing.T) {
	b := mustRead(t, "app.js")
	for _, want := range []string{"function applyHeldStates(", "function heldStateByName(", "function filledStateNote("} {
		if !strings.Contains(b, want) {
			t.Fatalf("app.js is missing %s; the filled pages show the template's states", want)
		}
	}
	if !strings.Contains(b, "applyHeldStates(controls)") {
		t.Fatal("the filled document's widgets are never set to the held states")
	}
	// inert, not disabled: the marks have to stay readable at full contrast.
	if !strings.Contains(b, `setAttribute("inert"`) {
		t.Fatal("the filled pages are not made inert")
	}
	// The group is reported by name, so the operator knows which marks to read off
	// the image.
	if !strings.Contains(b, "filledUnnamed.join(\", \")") {
		t.Fatal("the unnameable selections are not named in the page's own line")
	}
}

// The workbench is styled from the app's own sheet: the drawn pages, their
// captions, and the mode switch have rules here, and the vendor sheet only
// supplies what pdf.js's own markup needs.
func TestAdminWorkbenchCSSHasThePreviewFrame(t *testing.T) {
	b := mustRead(t, "app.css")
	for _, want := range []string{".wb-pdf-page", ".wb-pdf-modes", ".wb-mode", ".fields", ".preview-slot"} {
		if !strings.Contains(b, want) {
			t.Fatalf("app.css has no %s rule; the workbench is unstyled", want)
		}
	}
}
