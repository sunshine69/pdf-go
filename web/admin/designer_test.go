package admin

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The designer's geometry, tested where the geometry lives.
//
// The mapping from a drag on the screen to a box in the PDF is the one part of
// this feature that nothing else in the suite can catch. A Go test can prove the
// store round-trips a rectangle and that the writer puts an annotation at the
// numbers it is given; it cannot notice that the browser hands over a y measured
// from the top of the page. And the failure is not a crash: every box would land
// mirrored about the middle of the page, in the wrong place, in the right-looking
// shape, on both the screen and in the signed PDF. Only running the browser's own
// arithmetic can see that.
//
// So the two functions that do that arithmetic are extracted from app.js and run
// under node, with the same page sizes pdf.js reports for a US Letter page. If
// node is not on the machine this is running on, the test skips rather than
// passes: a geometry check that quietly does not run is worse than one that is
// absent, because it reads as coverage.

// The names extracted from app.js. They must stay top-level declarations there.
var designerFns = []string{"round2", "designerUserPoint", "designerBoxStyle"}

func nodeAvailable(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not installed; the designer geometry test needs it")
	}
}

// pullFunction cuts one top-level "function name(...) { ... }" out of app.js by
// brace matching. The alternative — a regex to the closing brace — is the exact
// class of bug this test exists to catch: a body with a nested block or a brace
// inside a string ends the match early, and the extracted function is silently
// truncated to something that still compiles.
func pullFunction(t *testing.T, src, name string) string {
	t.Helper()
	// "async " is allowed because the designer's render path is async, and the
	// body of an async function is exactly the part a test wants to read.
	re := regexp.MustCompile(`(?m)^(?:async )?function ` + regexp.QuoteMeta(name) + `\(`)
	loc := re.FindStringIndex(src)
	if loc == nil {
		t.Fatalf("app.js has no top-level function %s — it cannot be tested without it", name)
	}
	depth := 0
	start := loc[0]
	for i := loc[1]; i < len(src); i++ {
		switch src[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return strings.TrimSpace(src[start : i+1])
			}
		}
	}
	t.Fatalf("function %s never closes", name)
	return ""
}

// pullConst reads the right-hand side of one top-level "const NAME = ...;" out of
// app.js, so the harness asserts against the same limits the browser uses instead
// of the numbers this file hopes they are. The value is returned as text because
// some of them are expressions (DESIGNER_SCALE is a product of two other
// constants); the harness evaluates the same expression node evaluates.
func pullConst(t *testing.T, src, name string) string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^const ` + regexp.QuoteMeta(name) + `\s*=\s*(.+?);\s*$`)
	m := re.FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("app.js has no top-level const %s", name)
	}
	return strings.TrimSpace(m[1])
}

func constNum(t *testing.T, src, name string) float64 {
	t.Helper()
	v, err := strconv.ParseFloat(pullConst(t, src, name), 64)
	if err != nil {
		t.Fatalf("const %s is not a plain number: %q", name, pullConst(t, src, name))
	}
	return v
}

// The overlap this test exists to prevent: the paper was painted at a fixed scale
// in a grid column that could be narrower than the page, so the page ran out from
// under its own column and lay on top of the toolbox. The fix is a scale computed
// from the column, so the property to pin is "the painted page is never wider
// than the column that asked for it" — which no amount of round-trip geometry
// testing would catch, because the geometry was already self-consistent.
func TestDesignerPageFitsItsColumn(t *testing.T) {
	nodeAvailable(t)
	app := mustRead(t, "app.js")

	// DESIGNER_SCALE is a product of the two renderer constants, so those have to
	// come along or the harness cannot evaluate it.
	harness := ""
	for _, name := range []string{"PDFJS_PDF_TO_CSS", "PDFJS_SCALE", "DESIGNER_SCALE", "DZ_MIN_SCALE", "DZ_MAX_SCALE"} {
		harness += "const " + name + " = " + pullConst(t, app, name) + ";\n"
	}
	minS := constNum(t, app, "DZ_MIN_SCALE")
	maxS := constNum(t, app, "DZ_MAX_SCALE")
	if minS >= maxS {
		t.Fatalf("min scale %v must be below max scale %v", minS, maxS)
	}
	harness += pullFunction(t, app, "designerFitScale") + "\n"

	// US Letter is 612 by 792 points. The avail widths straddle a laptop window,
	// a narrow one, and a phone, plus the degenerate ones a column can measure
	// before it has been laid out.
	harness += `
const cases = [[612, 1400], [612, 940], [612, 800], [612, 560], [612, 320],
               [595, 419], [612, 0], [612, -5], [0, 800]];
let bad = 0;
for (const [w, avail] of cases) {
  const s = designerFitScale(w, avail);
  if (!(s > 0) || !isFinite(s)) {
    console.log("scale is not a usable number for page " + w + " in " + avail + ": " + s);
    bad++;
    continue;
  }
  if (s < DZ_MIN_SCALE - 1e-9 || s > DZ_MAX_SCALE + 1e-9) {
    console.log("scale " + s + " for page " + w + " in " + avail + " is outside [" +
      DZ_MIN_SCALE + "," + DZ_MAX_SCALE + "]");
    bad++;
  }
  // The overlap itself. Only check it where the column is wide enough for the
  // limits to allow a fit: below DZ_MIN_SCALE*page the page is deliberately
  // allowed to be wider than the column, because an unreadable page is worse.
  if (avail >= DZ_MIN_SCALE * w && w * s > avail + 0.5) {
    console.log("page of " + w + "pt painted at scale " + s + " is " + (w * s) +
      "px wide in a column of " + avail + "px — it would overlap the toolbox");
    bad++;
  }
}
// A column that cannot be measured must not produce a nonsense page.
if (designerFitScale(612, 0) !== DESIGNER_SCALE) {
  console.log("an unmeasurable column should fall back to the default scale, got " +
    designerFitScale(612, 0));
  bad++;
}
// Fitting must be monotonic: a wider column never paints a smaller page.
if (designerFitScale(612, 700) > designerFitScale(612, 701)) {
  console.log("fit is not monotonic in the column width");
  bad++;
}
console.log(bad === 0 ? "OK" : "FAILURES: " + bad);
`

	dir := t.TempDir()
	file := filepath.Join(dir, "fit.js")
	if err := os.WriteFile(file, []byte(harness), 0o600); err != nil {
		t.Fatalf("write harness: %v", err)
	}
	out, err := exec.Command("node", file).CombinedOutput()
	got := strings.TrimSpace(string(out))
	if err != nil {
		t.Fatalf("node: %v\n%s", err, got)
	}
	if got != "OK" {
		t.Errorf("the page does not always fit its column:\n%s", got)
	}
}
func TestDesignerGeometry(t *testing.T) {
	nodeAvailable(t)
	b := mustRead(t, "app.js")
	src := string(b)

	var js strings.Builder
	js.WriteString("function assert(cond, msg) { if (!cond) { console.error('FAIL: ' + msg); process.exitCode = 1; } }\n")
	js.WriteString("function near(a, b, msg) { if (!(Math.abs(a - b) < 0.001)) { console.error('FAIL: ' + msg + ' got ' + a + ' want ' + b); process.exitCode = 1; } }\n")
	for _, name := range designerFns {
		js.WriteString(pullFunction(t, src, name))
		js.WriteString("\n")
	}

	// A US Letter page in points, and the scale the designer draws it at. The
	// element is 60% of the drawn size to prove the mapping is a ratio and not a
	// hidden dependency on the page happening to be shown at 1:1 — a page inside a
	// narrow column, or a browser zoom, changes the element's size and must not
	// change the box.
	js.WriteString(`
var PAGE_W = 612, PAGE_H = 792, SCALE = 1.5333;
function shell(w, h) { return { user: { w: w, h: h }, scale: SCALE }; }

// 1. The four corners. These are the assertions a flipped axis cannot survive.
var s = shell(PAGE_W, PAGE_H);
var rect = { left: 0, top: 0, width: PAGE_W * SCALE, height: PAGE_H * SCALE };

var tl = designerUserPoint(s, rect, 0, 0);
near(tl.x, 0, 'top-left x');
near(tl.y, PAGE_H, 'top-left y is the top of the page, not 0');

var br = designerUserPoint(s, rect, rect.width, rect.height);
near(br.x, PAGE_W, 'bottom-right x');
near(br.y, 0, 'bottom-right y is the bottom of the page');

var cc = designerUserPoint(s, rect, rect.width / 2, rect.height / 2);
near(cc.x, PAGE_W / 2, 'centre x');
near(cc.y, PAGE_H / 2, 'centre y');

// 2. Halfway down the element is halfway up the page. Written out rather than
//    derived, so the direction of the flip is the thing being checked.
var mid = designerUserPoint(s, rect, 0, rect.height / 2);
near(mid.y, PAGE_H / 2, 'halfway down the element');

// 3. Zoom and column width. The same page at half the size maps to the same
//    point, because the function divides by the element before multiplying by
//    the page.
var half = designerUserPoint(s, { left: 0, top: 0, width: rect.width / 2, height: rect.height / 2 },
  rect.width / 4, rect.height / 4);
near(half.x, cc.x, 'a half-size element maps the same point');
near(half.y, cc.y, 'a half-size element maps the same height');

// 4. An element the size of nothing cannot produce a coordinate at all. A drag
//    on a page that has not been laid out yet measures 0x0; dividing by it would
//    hand the store NaN, which the store does catch but which would arrive as
//    "box 1: width is not a number" for what was really a click too early.
var none = designerUserPoint(s, { left: 0, top: 0, width: 0, height: 0 }, 3, 3);
assert(none === null, 'a zero-sized element has no answer');

// 5. Round trip: a box placed in user units and painted back must land where it
//    was measured. This is the pair of functions disagreeing about the flip — the
//    exact mistake the rest of this file cannot see, because each one is correct
//    read alone.
var box = { page: 1, kind: 'text', name: 'x', x: 72, y: 600, w: 200, h: 24 };
var st = designerBoxStyle(s, box);
var leftPx = parseFloat(st.left), topPx = parseFloat(st.top);
var back = designerUserPoint(s, rect, leftPx, topPx);
near(back.x, box.x, 'round trip x');
// top is the top edge of the box; the box's y is its bottom edge, so the height
// comes back in.
near(back.y, box.y + box.h, 'round trip y lands on the box top edge');

// 6. The bottom edge of the page and the top of the sheet, explicitly, in pixels.
var bottomBox = designerBoxStyle(s, { x: 0, y: 0, w: 10, h: 10 });
near(parseFloat(bottomBox.top), PAGE_H * SCALE - 10 * SCALE, 'a box at y=0 sits at the bottom of the element');
var topBox = designerBoxStyle(s, { x: 0, y: PAGE_H - 10, w: 10, h: 10 });
near(parseFloat(topBox.top), 0, 'a box at the top of the page sits at the top of the element');

// 7. Two decimal places are enough. The store holds float64 and the PDF writes
//    real numbers; the designer rounds so the JSON a Save posts is the same on
//    every click, and a name-free drag cannot grow the audit log by a byte.
near(round2(1.005), 1, 'round2 keeps two places');
near(round2(0.125), 0.13, 'round2 rounds away from zero');
near(round2(-0.001), 0, 'round2 of a sub-centipoint drag is zero');

// 8. A page smaller than the default. Nothing in this file assumes 612x792; the
//    page's own size is the only ruler, so an A4 sheet draws correctly in the
//    same code.
var a4 = shell(595.28, 841.89);
var a4rect = { left: 0, top: 0, width: 595.28 * SCALE, height: 841.89 * SCALE };
var a4mid = designerUserPoint(a4, a4rect, a4rect.width / 2, a4rect.height / 2);
near(a4mid.y, 841.89 / 2, 'A4 centre uses A4 height');
`)

	dir := t.TempDir()
	file := filepath.Join(dir, "geometry.js")
	if err := os.WriteFile(file, []byte(js.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("node", file).CombinedOutput()
	if err != nil || strings.Contains(string(out), "FAIL:") {
		t.Fatalf("designer geometry:\n%s\n%s", string(out), err)
	}
}

// The rules the geometry rests on. If one of these constants changes, the numbers
// above are not a test of the current code, so the test says so rather than
// quietly agreeing.
func TestDesignerGeometryAssumptions(t *testing.T) {
	b := mustRead(t, "app.js")
	src := string(b)
	for _, want := range []string{
		"const DESIGNER_SCALE = PDFJS_SCALE * PDFJS_PDF_TO_CSS;",
		"shell.user = { w: viewport.width / viewport.scale, h: viewport.height / viewport.scale };",
		"designerBoxes.push({",
		"await designerSave(true)",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js no longer contains %q", want)
		}
	}
}

// The toolbox and the store must agree about which kinds exist, and nothing in
// Go can see the toolbox. If layoutKinds gains "checkbox" and the toolbox stays
// disabled, the feature ships dark; if the toolbox enables a kind the writer does
// not build, an operator draws twenty boxes that come back as a validation error
// after a Save. So the two lists are read from their own files and compared here,
// which is the only place both are visible.
func TestDesignerToolboxKindsMatchTheStore(t *testing.T) {
	app := mustRead(t, "app.js")
	// layout.go is not embedded, so it is read off disk at its source path.
	lb, err := os.ReadFile(filepath.Join("..", "..", "internal", "signstore", "layout.go"))
	if err != nil {
		t.Fatalf("read layout.go: %v", err)
	}
	layout := string(lb)

	// The toolbox rows are ["kind", "Label", ready], the third value saying
	// whether the writer can honour the kind today.
	toolbox := regexp.MustCompile(`\["([a-z]+)", "[^"]*", (true|false)\]`)
	found := map[string]bool{}
	for _, m := range toolbox.FindAllStringSubmatch(app, -1) {
		found[m[1]] = m[2] == "true"
	}
	if len(found) == 0 {
		t.Fatal("app.js has no toolbox rows in [\"kind\", \"Label\", ready] form")
	}

	// The store's accepted set, from the map literal it validates against.
	accept := regexp.MustCompile(`layoutKinds = map\[string\]bool\{([^}]*)\}`)
	cm := accept.FindStringSubmatch(layout)
	if cm == nil {
		t.Fatal("layout.go no longer declares layoutKinds as a map literal")
	}
	stored := map[string]bool{}
	for _, m := range regexp.MustCompile(`"([a-z]+)":\s*true`).FindAllStringSubmatch(cm[1], -1) {
		stored[m[1]] = true
	}
	if len(stored) == 0 {
		t.Fatal("layout.go's layoutKinds is empty — nothing can be drawn at all")
	}

	for kind, offered := range found {
		if stored[kind] && !offered {
			t.Errorf("the store accepts kind %q but the toolbox still disables it — the feature is dark", kind)
		}
		if !stored[kind] && offered {
			t.Errorf("the toolbox offers kind %q but layout.go's layoutKinds does not accept it — a Save of that box 400s", kind)
		}
	}
	for kind := range stored {
		if _, ok := found[kind]; !ok {
			t.Errorf("the store accepts kind %q but the toolbox never mentions it", kind)
		}
	}
}

// The routes, in the order the operator uses them. A designer that never calls
// PUT layout cannot save, and one that calls it with the wrong shape 400s on the
// first Save; both are invisible to every other test in this file.
func TestDesignerUsesTheFourEndpoints(t *testing.T) {
	b := string(mustRead(t, "app.js"))
	for _, want := range []string{
		`"/designer/upload"`,
		`"/designer/" + sha + "/layout"`,
		`"/designer/" + sha + "/document"`,
		`"/designer/" + designerDoc.sha + "/layout"`,
		`"/designer/" + designerDoc.sha + "/dispatch"`,
		`method: "PUT"`,
		`body: JSON.stringify({ boxes: designerBoxes })`,
		`method: "POST", body: form`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("app.js never contains %q", want)
		}
	}
}

// The drawing is saved before it is sent, and the reason is on the line.
//
// dispatch reads the drawing back from the store by sha. Boxes that were drawn
// but never saved are simply not there, so a send that skipped the save would
// create an envelope of the previous drawing — or the untouched upload, which the
// server refuses only when that upload happens to have no fields of its own.
func TestDesignerSavesBeforeItSends(t *testing.T) {
	b := mustRead(t, "app.js")
	s := string(b)
	send := strings.Index(s, "async function designerSend(")
	if send < 0 {
		t.Fatal("no designerSend")
	}
	body := s[send:]
	end := strings.Index(body, "\n}\n")
	if end < 0 {
		t.Fatal("designerSend does not close")
	}
	body = body[:end]
	save := strings.Index(body, "await designerSave(")
	post := strings.Index(body, `"/designer/" + designerDoc.sha + "/dispatch"`)
	if save < 0 {
		t.Fatal("designerSend never saves the drawing")
	}
	if post < 0 {
		t.Fatal("designerSend never posts to dispatch")
	}
	if save > post {
		t.Error("designerSend dispatches before it saves — the envelope gets the previous drawing")
	}
}

// The page count is read off the drawn document, not off a server response.
//
// GET layout answers {sha, boxes} and POST upload answers {sha, pages, bytes,
// layouts}. Neither gives a resumed document a page count, because the number
// belongs to the PDF and the only component here that parses the PDF is pdf.js.
// Asking the server for it would mean a second parser and a second answer that
// can disagree with the one that laid out the page the operator drew on.
func TestDesignerTakesThePageCountFromTheRenderer(t *testing.T) {
	b := string(mustRead(t, "app.js"))
	if !strings.Contains(b, `doc.numPages + " page(s)"`) {
		t.Error("the page count is not taken from the parsed document")
	}
	for _, banned := range []string{"layout.pages", "designerDoc.pages"} {
		if strings.Contains(b, banned) {
			t.Errorf("app.js still reads a page count from the server via %q", banned)
		}
	}
	// The saved-drawing key on upload is "layouts"; the drawing key on layout read
	// is "boxes". Reading the wrong one opens a document whose boxes vanish.
	if !strings.Contains(b, "body.layouts") {
		t.Error("the upload answer's saved drawing is not read from body.layouts")
	}
}

// The kinds the writer cannot honour are present and refused, not hidden. An
// operator who cannot find "Signature" in the toolbox concludes the feature is
// missing; one who can draw it and then gets a 400 concludes the feature is
// broken. A disabled button with a title says which it is.
//
// Signature is in the ready column: the fielded step writes it as a /FT/Sig
// field and the party matched to its name signs inside it. Checkbox and date are
// still rectangles the store would hold and the writer would silently turn into
// a text box, so they stay refused.
// A party with no signature box signs in the default column on the document's
// last page, and an unused box stays an empty field on the signed document.
// Neither is visible on the screen where they were drawn — the page looks like a
// form with boxes on it either way — so the count line says which of the two the
// operator has made.
//
// Nothing drawn is said too: that is the ordinary case, and it is the one an
// operator reaches without thinking after drawing only text boxes.
//
// The page is named by number, and the number comes from pdf.js for the same
// reason the page count elsewhere does: the renderer is the only component here
// that parses the PDF, and the server's page count could disagree with the one
// that laid out the page the operator drew on.
//
// It counts rather than matches names on purpose. The matcher's name rules are
// its own (internal/pdf/sigboxes.go) and a second copy of them here would drift;
// how many boxes go round is the smaller of the two lists, because each box is
// used once, and that is all the warning needs.
func TestDesignerWarnsWhenBoxesAndPartiesDoNotLineUp(t *testing.T) {
	b := string(mustRead(t, "app.js"))
	for _, want := range []string{
		"function designerSigBoxNote()",
		`Math.min(boxes.length, parties.length)`,
		"have no box of their own and ",
		`"sign in the default column at the bottom-left of "`,
		`"the last page (" + designerNumPages + ")"`,
		"No signature box drawn, so",
		"nobody signs in",
		// The number reaches the line rather than only the header: pdf.js
		// answers after the dispatch form is built, so the count line has to be
		// recomputed when it does.
		"designerNumPages = doc.numPages",
	} {
		if !strings.Contains(b, want) {
			t.Errorf("app.js no longer contains %q", want)
		}
	}
	// The line is recomputed when a party is added, typed into, or removed —
	// otherwise it reports what was true when the last box was drawn.
	for _, want := range []string{
		"n.addEventListener(\"input\", updateDesignerFieldCount)",
		"updateDesignerFieldCount();",
	} {
		if !strings.Contains(b, want) {
			t.Errorf("app.js no longer contains %q", want)
		}
	}
}

func TestDesignerRefusesUnsupportedKindsInsteadOfHidingThem(t *testing.T) {
	b := string(mustRead(t, "app.js"))
	for _, want := range []string{
		`["signature", "Signature", true]`,
		`["checkbox", "Checkbox", false]`,
		`["date", "Date", false]`,
		"b.disabled = true;",
		"b.title =",
	} {
		if !strings.Contains(b, want) {
			t.Errorf("app.js no longer contains %q", want)
		}
	}
}

// The designer's CSS. The vendor sheet loads first and styles .page and
// .canvasWrapper; the drawing layer has to sit above the canvas it is painted on
// and pass an empty-area press through to the surface underneath, or a second box
// cannot be drawn on a page that already has one.
// cssRule returns the body of the first top-level rule whose selector list
// includes the given selector, so a test can assert on what a rule declares
// without depending on how it is wrapped or commented.
func cssRule(t *testing.T, css, selector string) string {
	t.Helper()
	// The boundary matters: ".wb-pdf-page" is a prefix of ".wb-pdf-pages", and
	// without it the helper returns the wrong rule and the test passes for the
	// wrong reason.
	re := regexp.MustCompile(`(?m)[^\r\n{}]*` + regexp.QuoteMeta(selector) + `\b[^\r\n{}]*\{`)
	loc := re.FindStringIndex(css)
	if loc == nil {
		t.Fatalf("app.css has no rule for %q", selector)
	}
	end := strings.IndexByte(css[loc[1]:], '}')
	if end < 0 {
		t.Fatalf("the rule for %q never closes", selector)
	}
	return css[loc[1] : loc[1]+end]
}

// ruleBody finds a rule by its selector written out in full, rather than by a
// selector shape. cssRule cannot be used for a selector that ends in ")" — its
// trailing \b needs a word character and there is none after a closing paren.
func ruleBody(t *testing.T, css, selectorText string) string {
	t.Helper()
	at := strings.Index(css, selectorText)
	if at < 0 {
		t.Fatalf("app.css has no rule for %q", selectorText)
	}
	open := strings.IndexByte(css[at:], '{')
	if open < 0 {
		t.Fatalf("the rule for %q never opens", selectorText)
	}
	end := strings.IndexByte(css[at+open:], '}')
	if end < 0 {
		t.Fatalf("the rule for %q never closes", selectorText)
	}
	return css[at+open+1 : at+open+1+end]
}

// The fit is only real if the code runs. TestDesignerPageFitsItsColumn proves the
// arithmetic picks a sane scale; it would still pass if nothing called it, if the
// observer were never attached, or if the observer outlived the view and repainted
// a document that had been navigated away from.
func TestDesignerRefollowsTheColumnOnResize(t *testing.T) {
	app := mustRead(t, "app.js")
	css := string(mustRead(t, "app.css"))

	// The page must be sized from the column, not from a constant.
	for _, want := range []string{
		"designerFitScale(base.width, host.clientWidth)",
		"designerFitScale(shell.user.w, avail)",
		"getViewport({ scale: scale })",
	} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js no longer contains %q — the page is not being sized from its column", want)
		}
	}
	// Nothing may paint the page at the constant scale any more.
	if strings.Contains(app, "getViewport({ scale: DESIGNER_SCALE })") {
		t.Errorf("app.js still paints a designer page at the fixed DESIGNER_SCALE — that is the overlap")
	}
	// The observer: attached to the column, and torn down with the view.
	for _, want := range []string{
		"new ResizeObserver(",
		"designerResize.observe(canvasCol)",
		"designerResize.disconnect()",
		"!canvasCol.isConnected",
	} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js no longer contains %q — the column width is not being followed", want)
		}
	}
	// A canvas cannot be resized by CSS; a second render on a canvas that is
	// still being drawn into produces a page that is part one size, part another.
	for _, want := range []string{
		"shell.rendering = true;",
		"if (shell.rendering) {",
		"shell.wantViewport = viewport;",
		"return paintDesignerPage(shell, next, gen).then(drain);",
	} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js no longer contains %q — concurrent renders of one canvas are unguarded", want)
		}
	}
	// min-width:0 on the paper column. Without it a 1fr track refuses to shrink
	// below its content, which is the mechanism that let the page push the
	// toolbox off in the first place.
	// Read the rule body rather than matching a formatted line: the block carries
	// explanatory comments, and a test that fails because a comment moved is a
	// test that will be deleted.
	paper := cssRule(t, css, ".dz-pages")
	for _, want := range []string{"min-width: 0", "overflow-y: auto"} {
		if !strings.Contains(paper, want) {
			t.Errorf("app.css: the .dz-pages rule no longer declares %q — a page wider than its column will widen the track and overlap the toolbox", want)
		}
	}
	// The vendor sheet gives .page a 9px transparent border under border-box
	// sizing, which makes the content box narrower than the canvas the JS sized:
	// the canvas is then displayed squashed to fit, so the page shows at a
	// different px-per-point than the scale the JS asked for, and boxes drawn over
	// it land in the wrong place. The workbench can live with that because pdf.js
	// lays its own widget layer against the same box; the designer draws its own
	// rectangles, so its paper must have no border.
	if !strings.Contains(css, ".dz-pages .pdfViewer .page { border: 0; }") {
		t.Errorf("app.css: the designer's .page has its vendor border back — the canvas will be displayed squashed and drawn boxes will drift")
	}
	// The floor case: below DZ_MIN_SCALE the page is allowed to be wider than the
	// column rather than unreadable, so something has to scroll it, and it is the
	// per-page wrapper that does.
	page := cssRule(t, css, ".wb-pdf-page")
	for _, want := range []string{"max-width: 100%", "overflow-x: auto"} {
		if !strings.Contains(page, want) {
			t.Errorf("app.css: the .wb-pdf-page rule no longer declares %q — an over-wide page would spill across the toolbox instead of scrolling", want)
		}
	}
	// The console caps #page at 62rem, which is right for prose and tables but
	// leaves a drawing canvas only about 30rem wide once the page list and the
	// toolbox have taken their tracks. The designer lifts the cap for itself and
	// only for itself: the class goes on in showDesigner and comes off in clear(),
	// which every view passes through, so no other view inherits the widening.
	// Match the declaration, not the selector: the same selector also appears in
	// the phone media query, so a test that only looks for it there passes with
	// the cap firmly back in place.
	wide := cssRule(t, css, "body.view-wide #page, body.view-wide .top .bar")
	if !strings.Contains(wide, "max-width: none") {
		t.Errorf("app.css: the body.view-wide rule no longer lifts the 62rem cap — the designer paper is starved of width")
	}
	for _, want := range []string{
		`document.body.classList.add("view-wide")`,
		`document.body.classList.remove("view-wide")`,
	} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js no longer contains %q — either the designer is not widened, or another view inherits the widening", want)
		}
	}
}

// The overlay of the fields a document already has.
//
// The designer used to paint every page with annotationMode 0 — paper only — and
// told the operator so in its own subtitle. A tenancy agreement or a vendor form
// that arrives WITH an AcroForm therefore opened as blank paper, and every field
// had to be drawn again by hand. These assertions are the shape that fix cannot
// silently lose: the page must render its widgets, the widget layer must be
// rebuilt and refilled on every re-render, and the values typed into the page's
// own controls must reach the fill spec under the names the fill matches on.
func TestDesignerOverlaysTheDocumentsOwnFields(t *testing.T) {
	s := string(mustRead(t, "app.js"))

	// 1. The canvas renders the widgets, and renders them from a storage that
	// outlives the layer. annotationMode 0 is what made the page blank.
	paint := pullFunction(t, s, "paintDesignerPage")
	for _, want := range []string{
		"AnnotationMode.ENABLE_STORAGE",
		"annotationStorage: shell.fieldStorage",
		"attachDesignerFields(shell, viewport, gen)",
	} {
		if !strings.Contains(paint, want) {
			t.Errorf("paintDesignerPage no longer contains %q — the page is painted as blank paper again", want)
		}
	}
	if strings.Contains(paint, "annotationMode: 0") {
		t.Errorf("paintDesignerPage sets annotationMode 0 — the document's own fields would not be drawn")
	}

	// 2. The storage is made once per page, on the shell, before the first paint.
	// A new one per render would empty every box on a window resize.
	draw := pullFunction(t, s, "drawDesignerPages")
	if !strings.Contains(draw, "shell.fieldStorage = pageStorage()") {
		t.Errorf("drawDesignerPages does not give each page one storage — typed values would not survive a resize")
	}

	// 3. The layer is rebuilt from the real annotation data, and keyed by the
	// names the fill uses rather than pdf.js's internal ids.
	attach := pullFunction(t, s, "attachDesignerFields")
	for _, want := range []string{
		"getAnnotations()",
		"names.set(a.id, a.fieldName)",
		"renderForms: true",
		"snapshotDesignerFields(shell)",
		"restoreDesignerFields(shell)",
		"classList.add(\"dz-fieldlayer\")",
	} {
		if !strings.Contains(attach, want) {
			t.Errorf("attachDesignerFields no longer contains %q — the overlay is not built from the document", want)
		}
	}
	// The snapshot is taken BEFORE the old layer is thrown away, or there is
	// nothing to restore from.
	snapAt := strings.Index(attach, "snapshotDesignerFields(shell)")
	removeAt := strings.Index(attach, "shell.fieldLayer.div.remove()")
	if snapAt < 0 || removeAt < 0 || snapAt > removeAt {
		t.Errorf("attachDesignerFields snapshots the layer after removing it — a resize drops what was typed")
	}

	// 4. The join back to the fill spec's names goes through the annotation
	// dictionary, not through a guess at pdf.js's id format.
	vals := pullFunction(t, s, "designerPageValues")
	if !strings.Contains(vals, "shell.fieldNames.get(") {
		t.Errorf("designerPageValues does not map the widget back through fieldNames — the id pdf.js uses is not the field name")
	}

	// 5. What was typed is sent. The old spec sent an empty values map, which was
	// honest only while the page had nothing to type into.
	send := s[strings.Index(s, "async function designerSend("):]
	if !strings.Contains(send, "designerPageValues()") {
		t.Errorf("designerSend does not collect the page's values — typing into the document would be lost on send")
	}
	if strings.Contains(send, "values: {}") {
		t.Errorf("designerSend still sends an empty values map")
	}

	// 6. A document with fields of its own is dispatchable with nothing drawn.
	// The refusal has to name both halves of what is missing.
	if !strings.Contains(send, "!designerBoxes.length && !typedNames.length") {
		t.Errorf("designerSend refuses on boxes alone — a document typed into but not drawn on cannot be sent")
	}
}

// The overlay is a layer of live controls over a drag surface, and the two must
// not fight. A widget has to take the click and the paper beside it has to start
// a box, which means the layer is transparent and only the controls inside it
// are not.
func TestDesignerFieldLayerAndDragSurfaceCoexist(t *testing.T) {
	c := string(mustRead(t, "app.css"))
	layer := cssRule(t, c, ".dz-fieldlayer")
	if !strings.Contains(layer, "z-index: 2") {
		t.Errorf(".dz-fieldlayer has no z-index of its own — with the drag surface at 2 and the boxes at 3 the ordering is whatever the file happens to say")
	}
	if !strings.Contains(c, "input, textarea, select) { pointer-events: auto") {
		t.Errorf("app.css no longer makes the overlaid controls clickable — the operator could see the fields and not type in them")
	}
	if strings.Contains(layer, "pointer-events: auto") {
		t.Errorf(".dz-fieldlayer itself takes the press — dragging across a fielded page would draw no box")
	}
}

// A check box and a radio have to show the mark.
//
// The vendored sheet sets appearance:none on every check box and radio, on the
// assumption that the viewer paints the mark from the file's own appearance
// stream — into a canvas this build does not create for these widgets. The
// result was a control that was genuinely clickable and showed nothing: the
// state flipped and the page looked untouched, so the operator reasonably
// reported the radio as "not clickable". And a radio with square corners reads
// as a check box that refuses to be ticked.
func TestDesignerDrawsTheCheckAndRadioMarks(t *testing.T) {
	c := string(mustRead(t, "app.css"))
	for _, want := range []string{
		".dz-fieldlayer .buttonWidgetAnnotation.checkBox input:checked {",
		".dz-fieldlayer .buttonWidgetAnnotation.radioButton input:checked {",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("app.css has no rule %q — a click would change the state and draw nothing", want)
		}
	}
	box := cssRule(t, c, ".dz-fieldlayer .buttonWidgetAnnotation.checkBox input:checked")
	radio := cssRule(t, c, ".dz-fieldlayer .buttonWidgetAnnotation.radioButton input:checked")
	for _, rule := range []struct{ kind, body string }{{"check box", box}, {"radio", radio}} {
		if !strings.Contains(rule.body, "background-image") {
			t.Errorf("the checked %s rule sets no background-image — the mark would not be drawn", rule.kind)
		}
	}
	if !strings.Contains(radio, "background-image") || !strings.Contains(cssRule(t, c, ".dz-fieldlayer .buttonWidgetAnnotation.radioButton input"), "border-radius: 50%") {
		t.Errorf("a radio is not round — it reads as a check box that cannot be ticked")
	}
	// Both marks have to go away when the control is off. A tick drawn by
	// background-image on an unchecked box is a lie in the other direction.
	for _, want := range []string{
		".dz-fieldlayer .buttonWidgetAnnotation:is(.checkBox, .radioButton) input:not(:checked) {",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("app.css has no rule %q — an unchecked control could keep a mark", want)
		}
	}
	if !strings.Contains(ruleBody(t, c, ".dz-fieldlayer .buttonWidgetAnnotation:is(.checkBox, .radioButton) input:not(:checked) {"), "background-image: none") {
		t.Errorf("the unchecked rule does not clear background-image")
	}
}

// The four widgets of one radio group are all named Group11 and all carry the
// DOM value "on". The only thing that distinguishes choosing the third from
// choosing the first is the /AS the file puts on that widget, which pdf.js
// reports on the annotation and never puts on the input.
func TestDesignerRadioSendsItsOwnMark(t *testing.T) {
	s := string(mustRead(t, "app.js"))

	attach := pullFunction(t, s, "attachDesignerFields")
	if !strings.Contains(attach, "shell.fieldMarks = marks") {
		t.Errorf("attachDesignerFields keeps no per-widget mark map — every radio in a group exports the same value")
	}
	// The mark comes off the annotation, under whichever key pdf.js uses for the
	// kind of button it is: exportValue for a check box, buttonValue for a radio.
	if !strings.Contains(attach, "a.exportValue || a.buttonValue") {
		t.Errorf("attachDesignerFields does not read both exportValue and buttonValue — the radio's mark is only on buttonValue")
	}

	vals := pullFunction(t, s, "designerPageValues")
	if !strings.Contains(vals, "shell.fieldMarks.get(") {
		t.Errorf("designerPageValues does not use the mark map — it would send \"on\" for whichever radio was clicked")
	}
	// "on" and "Off" are the DOM's own values and never a mark the document
	// defines: "on" is what an unmarked input reports, and "Off" is the absence
	// of a mark, so recording either would put a value the fill cannot match.
	if strings.Contains(vals, "inp.value || true") {
		t.Errorf("designerPageValues still falls back to the DOM value for a radio")
	}
	// "Off" is the absence of a mark, not a mark: a group with nothing selected
	// still carries /AS /Off on each widget, and recording that would report a
	// value for a radio nobody clicked.
	if !strings.Contains(attach, `mark !== "Off"`) {
		t.Errorf("the mark map does not skip \"Off\" — an unselected radio would look like a chosen one")
	}
}

// A drawn box carries the text the operator typed.
//
// The store, the layout round trip, and the writer all handle a box's value. The
// client was the one link that did not: default_value was written as "" when the
// box was drawn and no control existed to change it afterwards, so every drawn
// field arrived empty while the document's own fields worked fine.
func TestDesignerDrawnBoxKeepsItsValue(t *testing.T) {
	s := string(mustRead(t, "app.js"))

	// The box model must start with a value slot, and the row must offer a
	// control that writes it.
	if !strings.Contains(s, "default_value:") {
		t.Fatal("no default_value in the box model")
	}
	if !strings.Contains(s, "\"dz-boxvalue\"") {
		t.Error("the box list has no value input — a drawn box cannot hold text")
	}
	if !strings.Contains(s, "box.default_value = val.value") {
		t.Error("typing in the box row never reaches box.default_value")
	}
	// The save must notice a changed value. Counting boxes made a filled value
	// invisible, which is why the button sat disabled over an unsaved edit.
	fp := pullFunction(t, s, "boxesFingerprint")
	if !strings.Contains(fp, "default_value") {
		t.Error("the save fingerprint ignores default_value — a filled value would not enable save")
	}
	dirty := pullFunction(t, s, "markDesignerDirty")
	if strings.Contains(dirty, "designerSaveBtn.disabled = true") {
		t.Error("markDesignerDirty disables Save — the operator cannot save without drawing")
	}
	if !strings.Contains(dirty, "designerSaveBtn.disabled = false") {
		t.Error("markDesignerDirty never enables Save")
	}
	// dispatch must compare the same fingerprint, not a box count.
	send := s[strings.Index(s, "async function designerSend("):]
	send = send[:strings.Index(send, "\n}\n")]
	if strings.Contains(send, "designerBoxes.length !== designerSavedCount") {
		t.Error("designerSend still decides to save by box count — an edited value is not sent")
	}
	if !strings.Contains(send, "boxesFingerprint()") {
		t.Error("designerSend never compares the saved content")
	}
}

// The saved document is reachable from the page that made it.
//
// The designer writes the fielded PDF into the store and answers with a sha. If
// nothing links to it, the operator's only way to see the result of their own
// drawing is to type a 64-character hash into curl.
func TestDesignerLinksToTheFieldedDocument(t *testing.T) {
	s := string(mustRead(t, "app.js"))
	if !strings.Contains(s, "See the fielded document") {
		t.Error("no control offers the operator the document the drawing produces")
	}
	prev := pullFunction(t, s, "designerPreviewFielded")
	for _, want := range []string{
		"/fielded",
		"fielded_sha",
		"/document",
		"showResultDialog",
	} {
		if !strings.Contains(prev, want) {
			t.Errorf("designerPreviewFielded never touches %q", want)
		}
	}
	// An unsaved drawing would field the previous one, which is the same trap the
	// dispatch path guards against.
	if !strings.Contains(prev, "boxesFingerprint()") {
		t.Error("the preview fields a drawing the server has never seen")
	}
}

func TestDesignerCSSHasTheLayers(t *testing.T) {
	c := string(mustRead(t, "app.css"))
	for _, want := range []string{
		".dz-cols",
		".dz-layer { position: absolute; inset: 0; pointer-events: none;",
		".dz-surface { position: absolute; inset: 0;",
		".dz-rect {",
		"pointer-events: auto;",
		".dz-boxrow .dz-name",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("app.css no longer contains %q", want)
		}
	}
}

// The stage renders the SERVER's bytes, not the file that was picked.
//
// The bug this pins: upload can rewrite the document — the split of a name used
// on two pages is the case that shipped — and the designer used to hand the
// picked bytes to pdf.js while the overlay's names came from the server's split
// schema. The operator then saw two separately named controls, typed into one,
// and watched page 2 fill with the same text: the widgets underneath were still
// two annotations of one field. Reading the stored document back is the only way
// the paper and the names agree.
func TestDesignerRendersTheStoredBytesNotTheUpload(t *testing.T) {
	b := string(mustRead(t, "app.js"))
	up := pullFunction(t, b, "designerUpload")
	if !strings.Contains(up, `designerBytes("/designer/" + body.sha + "/document")`) {
		t.Error("designerUpload does not read the stored document back — the stage renders the upload's own bytes")
	}
	if strings.Contains(up, "designerDoc = { sha: body.sha, name: name, bytes: bytes }") {
		t.Error("designerUpload still hands the picked bytes to the stage")
	}
	// The stage must draw from designerDoc.bytes, so where those bytes come from
	// is the whole of the fix; a render that read some other buffer would make
	// the fetch above pointless.
	draw := pullFunction(t, b, "drawDesignerPages")
	if !strings.Contains(draw, "designerDoc.bytes") {
		t.Error("drawDesignerPages does not render designerDoc.bytes")
	}
}
