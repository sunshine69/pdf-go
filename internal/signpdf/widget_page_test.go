package signpdf

import (
	"os"
	"path/filepath"
	"testing"
)

// The page a signature lands on.
//
// PartyWidget used to return Page: 1 unconditionally, so every envelope in the
// system signed on page 1 however the drafter had placed the signature boxes.
// These tests pin the two things that were wrong: that a base naming a page is
// honoured, and that the stack offsets within that page rather than walking the
// later signatures back onto page 1.

func TestPartyWidgetDefaultReproducesTheFixedColumn(t *testing.T) {
	// A zero base is what every envelope created before there were widget
	// columns reads back as. Its geometry must not drift, or the fix moves
	// every existing document's signatures.
	first := PartyWidget(Widget{}, 0)
	if first.Page != 1 {
		t.Errorf("default first page = %d, want 1", first.Page)
	}
	if first.X != WidgetX || first.Y != WidgetY {
		t.Errorf("default first box = (%v,%v), want (%v,%v)",
			first.X, first.Y, WidgetX, WidgetY)
	}
	if first.W != AppearanceWidth || first.H != AppearanceHeight {
		t.Errorf("default box = %vx%v, want %vx%v",
			first.W, first.H, AppearanceWidth, AppearanceHeight)
	}
	for i := 1; i < 4; i++ {
		want := WidgetY + WidgetStride*float64(i)
		if got := PartyWidget(Widget{}, i).Y; got != want {
			t.Errorf("party %d sits at y=%v, want %v", i, got, want)
		}
	}
}

func TestPartyWidgetHonoursABaseThatNamesAPage(t *testing.T) {
	for _, page := range []int{2, 3, 17} {
		for i := 0; i < 3; i++ {
			w := PartyWidget(Widget{Page: page}, i)
			if w.Page != page {
				t.Errorf("party %d on page %d landed on page %d", i, page, w.Page)
			}
			// The page moves; the column and the stack do not change shape.
			if w.X != WidgetX {
				t.Errorf("party %d on page %d moved to x=%v, want %v", i, page, w.X, WidgetX)
			}
			if want := WidgetY + WidgetStride*float64(i); w.Y != want {
				t.Errorf("party %d on page %d sits at y=%v, want %v", i, page, w.Y, want)
			}
		}
	}
}

func TestPartyWidgetStacksUpwardFromACoordinateBase(t *testing.T) {
	// PDF's origin is the bottom-left, so a stack grows upward. A base of the
	// default corner has to reproduce the default column, which is what makes
	// the two paths one geometry instead of two.
	base := Widget{Page: 2, X: WidgetX, Y: WidgetY}
	for i := 0; i < 3; i++ {
		got := PartyWidget(base, i)
		want := PartyWidget(Widget{}, i)
		if got.X != want.X || got.Y != want.Y {
			t.Errorf("coordinate base party %d = (%v,%v), want the default column (%v,%v)",
				i, got.X, got.Y, want.X, want.Y)
		}
		if got.Page != 2 {
			t.Errorf("coordinate base party %d landed on page %d, want 2", i, got.Page)
		}
	}
	if top, below := PartyWidget(base, 1), PartyWidget(base, 0); top.Y <= below.Y {
		t.Errorf("party 1 at y=%v is not above party 0 at y=%v; the stack walks down into overlap",
			top.Y, below.Y)
	}
	if gap := PartyWidget(base, 1).Y - PartyWidget(base, 0).Y; gap < AppearanceHeight {
		t.Errorf("stack gap = %v, less than the %v pt box height; boxes will overlap",
			gap, AppearanceHeight)
	}
}

func TestPartyWidgetKeepsACallerSizedBox(t *testing.T) {
	w := PartyWidget(Widget{W: 300, H: 120}, 1)
	if w.W != 300 || w.H != 120 {
		t.Errorf("caller box = %vx%v, want 300x120", w.W, w.H)
	}
}

// A named field carries one signature: its own rectangle. Offsetting the stack
// from a field would walk the second party's box off the field, which is worse
// than falling back to the default column.
func TestPartyWidgetAnchorsOnlyTheFirstPartyToAField(t *testing.T) {
	base := Widget{Field: "Signature", Page: 4}
	if got := PartyWidget(base, 0); got.Field != "Signature" {
		t.Errorf("first party field = %q, want the anchor to survive", got.Field)
	}
	if got := PartyWidget(base, 1); got.Field != "" {
		t.Errorf("second party field = %q, want the anchor dropped to the stack", got.Field)
	}
	if got := PartyWidget(base, 1); got.Page != 4 {
		t.Errorf("second party page = %d, want the anchored page kept", got.Page)
	}
	if got := PartyWidget(base, 1); got.Y != WidgetY+WidgetStride {
		t.Errorf("second party y = %v, want the default stack row", got.Y)
	}
}

func TestPartyWidgetNormalisesAJunkPage(t *testing.T) {
	// -1 is not junk: it is LastPage, resolved against the document by
	// placement. Everything else below the first page has no meaning and is
	// pulled back to page 1 rather than erroring a signing session.
	for _, page := range []int{0, -2, -40} {
		if got := PartyWidget(Widget{Page: page}, 0).Page; got != 1 {
			t.Errorf("page %d normalised to %d, want 1", page, got)
		}
	}
}

func TestLastPageSurvivesTheStackUntilPlacement(t *testing.T) {
	// The sentinel has to reach placement intact: PartyWidget and normalizeWidget
	// both run before the document is in hand, and either of them converting it
	// to page 1 would put every default signature back where it started.
	for i := 0; i < 3; i++ {
		w := PartyWidget(Widget{Page: LastPage}, i)
		if w.Page != LastPage {
			t.Errorf("party %d page = %d, want the sentinel kept for placement", i, w.Page)
		}
		// The stack itself is unchanged; only the page moved.
		if w.X != WidgetX || w.Y != WidgetY+float64(i)*WidgetStride {
			t.Errorf("party %d box = (%v,%v), want the default column", i, w.X, w.Y)
		}
		if got := normalizeWidget(w); got.Page != LastPage {
			t.Errorf("normalise turned the sentinel into page %d", got.Page)
		}
	}
}

// multiPagePDF is a document with more than one page, so that "the last page"
// is a different answer from "page 1". sample1.pdf has two pages, which would
// let a bug that resolved LastPage to 2 pass for the wrong reason on a longer
// document; this fixture has five.
func multiPagePDF(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "sample4.pdf"))
	if err != nil {
		t.Fatalf("testdata/sample4.pdf: %v", err)
	}
	return data
}

func TestPlacementResolvesLastPageAgainstTheDocument(t *testing.T) {
	doc, err := openForTest(multiPagePDF(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	n := doc.Reader().NumPage()
	if n < 2 {
		t.Fatalf("the fixture has %d page(s); this test needs two", n)
	}
	_, _, got, err := placement(doc, Widget{Page: LastPage})
	if err != nil {
		t.Fatalf("placement: %v", err)
	}
	if got.Page != n {
		t.Errorf("LastPage resolved to page %d, want %d", got.Page, n)
	}
	// A named page is not touched by the resolution.
	for _, page := range []int{1, n} {
		_, _, w, err := placement(doc, Widget{Page: page})
		if err != nil {
			t.Fatalf("page %d: %v", page, err)
		}
		if w.Page != page {
			t.Errorf("page %d became %d", page, w.Page)
		}
	}
	// And the stack that starts on the last page stays on it: the offset moves
	// rows within a page, never onto another one.
	for i := 0; i < 3; i++ {
		_, _, w, err := placement(doc, PartyWidget(Widget{Page: LastPage}, i))
		if err != nil {
			t.Fatalf("party %d: %v", i, err)
		}
		if w.Page != n {
			t.Errorf("party %d landed on page %d, want the last page %d", i, w.Page, n)
		}
	}
}

func TestPlacementClampsAStackThatRunsOffTheTop(t *testing.T) {
	// The consequence of clamping, which the word "clamp" does not convey: a
	// stack that no longer fits does not walk off the page and does not error.
	// Every remaining party is placed at the SAME maximum y, so the signatures
	// pile up on one another and only the last one is legible.
	//
	// A drafter who places the base high on the page therefore gets a document
	// that signs, verifies, and reads wrong. This pins the behaviour in
	// executable form: the fix is to place the base lower, not to sign again.
	doc, err := openForTest(testPDF(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	box, err := cropBox(doc, 1)
	if err != nil {
		t.Fatalf("crop box: %v", err)
	}
	maxY := box[3] - margin - AppearanceHeight

	// A base with room for exactly two boxes: the third has nowhere to go.
	base := maxY - WidgetStride
	seen := map[float64]int{}
	for i := 0; i < 3; i++ {
		w := PartyWidget(Widget{Page: 1, X: WidgetX, Y: base}, i)
		x, y, _, err := placement(doc, w)
		if err != nil {
			t.Fatalf("party %d: placement: %v", i, err)
		}
		if y > maxY {
			t.Fatalf("party %d at y=%v is above the last legal y=%v", i, y, maxY)
		}
		if x != WidgetX {
			t.Errorf("party %d moved to x=%v, want %v", i, x, WidgetX)
		}
		seen[y]++
	}
	if seen[maxY] < 2 {
		t.Fatalf("expected the overflowing parties to share y=%v, got %v", maxY, seen)
	}
}
