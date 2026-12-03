package signflow

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sunshine69/pdf-go/internal/pdf"
	"github.com/sunshine69/pdf-go/internal/signpdf"
	"github.com/sunshine69/pdf-go/internal/signstore"
)

// Nothing positioned means the last page.
//
// The batch placed every unpositioned signature on page 1, because page 1 was
// the constant the first implementation reached for and nothing ever revisited
// it. On a five page purchase order that puts the parties' signatures above
// their names and below the terms they were agreeing to — a document that
// verifies and reads wrong. A document asks for signatures at its end, so that
// is where a signing nobody positioned goes.
//
// The ground truth is the finished document's own field geometry: it is what a
// reader, a verifier and a printout see.

// multiPageTemplate is a document with more than one page, so that "the last
// page" is a different answer from "page 1". sample1.pdf has two pages, which
// would let a bug that always resolved the last page to 2 pass for the wrong
// reason; sample4.pdf has five.
func multiPageTemplate(t *testing.T) []byte {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "testdata", "sample4.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Skipf("testdata/sample4.pdf missing: %v", err)
	}
	n, err := pdf.PageCount(b)
	if err != nil {
		t.Fatalf("count pages: %v", err)
	}
	if n < 2 {
		t.Fatalf("the fixture has %d page(s); this test needs more than one", n)
	}
	return b
}

func TestNothingDrawnSignsOnTheLastPage(t *testing.T) {
	template := multiPageTemplate(t)
	last, err := pdf.PageCount(template)
	if err != nil {
		t.Fatalf("count pages: %v", err)
	}
	f := newBatchFixtureDrawn(t, 3, "", template, nil)
	f.consent(0, "Alice Adamson")
	f.consent(1, "Berta Brandt")
	f.consent(2, "Cesar Costa")

	out, err := f.runBatch()
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	data, err := f.deps.Store.GetPDF(out.Final)
	if err != nil {
		t.Fatalf("read final document: %v", err)
	}
	fields, err := pdf.FieldPages(data)
	if err != nil {
		t.Fatalf("read fields of the signed document: %v", err)
	}

	var stamped int
	for _, fld := range fields {
		if fld.Type != "signature" || !fld.HasWidget || len(fld.Rect) != 4 {
			continue
		}
		if fld.Rect[2] <= fld.Rect[0] || fld.Rect[3] <= fld.Rect[1] {
			continue // the template's own field, stamped in by nobody
		}
		stamped++
		if fld.Page != last {
			t.Errorf("party stamp %q is on page %d of %d, want the last page",
				fld.Name, fld.Page, last)
		}
	}
	if stamped != 3 {
		t.Fatalf("%d stamped party signatures, want 3", stamped)
	}
}

func TestADrawnBoxStillSignsOnItsOwnPageNotTheLast(t *testing.T) {
	// The default is a fallback, not a rule that overrides a drawing. A box on
	// page 1 stays on page 1 even though everyone else now goes to the end.
	template := multiPageTemplate(t)
	last, err := pdf.PageCount(template)
	if err != nil {
		t.Fatalf("count pages: %v", err)
	}
	boxes := []pdf.SignatureBox{
		{Name: "Alice Adamson", Page: 1, Rect: [4]float64{60, 600, 280, 680}},
	}
	f := newBatchFixtureDrawn(t, 2, "", sigBoxTemplate(t, template, boxes), boxes)
	f.consent(0, "Alice Adamson")
	f.consent(1, "Berta Brandt")

	out, err := f.runBatch()
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	data, err := f.deps.Store.GetPDF(out.Final)
	if err != nil {
		t.Fatalf("read final document: %v", err)
	}
	fields, err := pdf.FieldPages(data)
	if err != nil {
		t.Fatalf("read fields: %v", err)
	}
	byPage := map[int]int{}
	found := false
	for _, fld := range fields {
		if fld.Type != "signature" || !fld.HasWidget || len(fld.Rect) != 4 {
			continue
		}
		if fld.Rect[2] <= fld.Rect[0] || fld.Rect[3] <= fld.Rect[1] {
			continue
		}
		byPage[fld.Page]++
		if fld.Name == "Alice Adamson" {
			found = true
			if fld.Page != 1 {
				t.Errorf("the drawn box %q signed on page %d, where it was drawn is page 1",
					fld.Name, fld.Page)
			}
		}
	}
	if !found {
		t.Fatal("the drawn box carries no stamp; the assertion would prove nothing")
	}
	if byPage[last] != 1 {
		t.Errorf("%d stamps on the last page %d, want 1: Berta Brandt has no box of "+
			"their own and belongs at the end of the document", byPage[last], last)
	}
}

func TestAnExplicitWidgetPageIsNotOverridden(t *testing.T) {
	// The last page is the default, and an envelope that named a page named it
	// on purpose. widgetOf turning the unset column into LastPage must not
	// reach past a page the request actually carried.
	template := multiPageTemplate(t)
	last, err := pdf.PageCount(template)
	if err != nil {
		t.Fatalf("count pages: %v", err)
	}
	f := newBatchFixtureDrawn(t, 2, "", template, nil)
	f.setWidgetPage(t, 2)
	f.consent(0, "Alice Adamson")
	f.consent(1, "Berta Brandt")

	out, err := f.runBatch()
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	data, err := f.deps.Store.GetPDF(out.Final)
	if err != nil {
		t.Fatalf("read final document: %v", err)
	}
	fields, err := pdf.FieldPages(data)
	if err != nil {
		t.Fatalf("read fields: %v", err)
	}
	onTwo, onLast := 0, 0
	for _, fld := range fields {
		if fld.Type != "signature" || !fld.HasWidget || len(fld.Rect) != 4 {
			continue
		}
		if fld.Rect[2] <= fld.Rect[0] || fld.Rect[3] <= fld.Rect[1] {
			continue
		}
		if fld.Page == 2 {
			onTwo++
		}
		if fld.Page == last {
			onLast++
		}
	}
	if onTwo != 2 {
		t.Errorf("%d of 2 party stamps on the asked-for page 2 (last page %d holds %d); "+
			"the envelope's page was replaced by the new default", onTwo, last, onLast)
	}
}

func TestTheUnsetWidgetReadsAsLastPage(t *testing.T) {
	// widgetOf is the only place that knows the column was never filled, and
	// placement is the only place that knows the page count. This pins the
	// handoff between them: the zero column becomes the sentinel, and nothing
	// in between converts it back to page 1.
	if w := widgetOf(&signstore.Envelope{}); w.Page != signpdf.LastPage {
		t.Errorf("an envelope with no widget page reads as page %d, want the last-page sentinel",
			w.Page)
	}
	if w := widgetOf(&signstore.Envelope{WidgetPage: 3}); w.Page != 3 {
		t.Errorf("an envelope with page 3 reads as page %d", w.Page)
	}
	// A field anchor keeps its field: Sign moves the stamp to the field's own
	// page, so the last-page default does not pull a field-anchored signature
	// away from the field it was asked to sit on.
	anchored := widgetOf(&signstore.Envelope{WidgetField: "Signature"})
	if anchored.Field != "Signature" || anchored.Page != 0 {
		t.Errorf("anchored widget = %+v, want the field kept and the page left alone", anchored)
	}
	// A box someone positioned by coordinate is theirs, not the default's.
	// Someone who sent --widget-x and --widget-y and no page asked for a spot
	// and left the page to the old default; sliding that box to the last page
	// would relocate a working script's signatures without being asked to.
	if w := widgetOf(&signstore.Envelope{WidgetX: 60, WidgetY: 700}); w.Page != 0 {
		t.Errorf("coordinate-only widget reads as page %d, want page 1 (0): a positioned box stays put",
			w.Page)
	}
}
