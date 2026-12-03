package signflow

import (
	"context"
	"sort"
	"testing"

	"github.com/sunshine69/pdf-go/internal/pdf"
	"github.com/sunshine69/pdf-go/internal/signpdf"
)

// One drawn area per party, signed into.
//
// The envelope carries a single widget, and the batch spread every party down one
// column from it. An operator who loads a multi-page bond form, draws a signature
// area on the page where the parties actually sign, and dispatches got one party
// on that page at best and everyone else in the default column on page 1 — which
// is what "the signature box is back to the first page" describes.
//
// What is asserted is geometry: each drawn box must carry a stamp at the rectangle
// that was drawn, and a party with no box of their own must not take a rectangle
// somebody else's signature is already in.
//
// The stamps are read by rectangle rather than by field name. The signing library
// names the field it creates for a signature "Signature N", so a drawn box whose
// name were also matched by name would prove nothing about where the stamp went.

func sigBoxTemplate(t *testing.T, base []byte, boxes []pdf.SignatureBox) []byte {
	t.Helper()
	fields := make([]pdf.DrawnField, 0, len(boxes))
	for _, b := range boxes {
		fields = append(fields, pdf.DrawnField{Name: b.Name, Page: b.Page, Rect: b.Rect, Sig: true})
	}
	out, err := pdf.Fielded(base, fields)
	if err != nil {
		t.Fatalf("write the drawn boxes into the template: %v", err)
	}
	return out
}

// drawnSigBoxes stacks boxes down one page, each named for a party the fixture's
// parties(n) helper produces — which is what naming a box "Party 1 signature" in
// the designer's toolbox does.
func drawnSigBoxes(page int, y0 float64, names []string) []pdf.SignatureBox {
	out := make([]pdf.SignatureBox, 0, len(names))
	for i, name := range names {
		y := y0 - float64(i)*120
		out = append(out, pdf.SignatureBox{
			Name: name, Page: page, Rect: [4]float64{72, y, 252, y + 60},
		})
	}
	return out
}

func partyNamesOf(t *testing.T, f *batchFixture) []string {
	t.Helper()
	parties, err := f.deps.Store.ListParties(context.Background(), f.env.ID)
	if err != nil {
		t.Fatalf("parties: %v", err)
	}
	out := make([]string, 0, len(parties))
	for _, p := range parties {
		out = append(out, p.Name+" signature")
	}
	return out
}

// stampRects returns the rectangles the finished document's signature fields
// occupy, leaving out the fields that are the drawn boxes themselves — those are
// empty areas waiting to be signed, not signatures, and counting them as stamps
// would make every box look occupied no matter where the stamp landed.
func stampRects(t *testing.T, data []byte, drawn map[string]bool) map[string][][4]float64 {
	t.Helper()
	targets, err := pdf.FieldPages(data)
	if err != nil {
		t.Fatalf("read the signed document's fields: %v", err)
	}
	out := map[string][][4]float64{}
	for _, tgt := range targets {
		if tgt.Type != "signature" || !tgt.HasWidget || len(tgt.Rect) != 4 {
			// A signature field with no widget is a box nothing was stamped in; the widget is
			// the box on the page.
			continue
		}
		if drawn[tgt.Name] {
			continue
		}
		out[tgt.Name] = append(out[tgt.Name], [4]float64{tgt.Rect[0], tgt.Rect[1], tgt.Rect[2], tgt.Rect[3]})
	}
	return out
}

func TestEachPartySignsInTheBoxDrawnForThem(t *testing.T) {
	f := newBatchFixture(t, 3)
	boxes := drawnSigBoxes(2, 420, partyNamesOf(t, f))
	f = newBatchFixtureDrawn(t, 3, "", sigBoxTemplate(t, sampleBytes(t), boxes), boxes)

	f.consent(0, "Alice Adamson")
	f.consent(1, "Berta Brandt")
	f.consent(2, "Cesar Costa")

	out, err := f.runBatch()
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	data, err := f.deps.Store.GetPDF(out.Final)
	if err != nil {
		t.Fatalf("read the signed document: %v", err)
	}
	drawn := map[string]bool{}
	byName := map[string]pdf.SignatureBox{}
	for _, b := range boxes {
		drawn[b.Name] = true
		byName[b.Name] = b
	}
	stamps := stampRects(t, data, drawn)
	all := [][4]float64{}
	for _, rects := range stamps {
		all = append(all, rects...)
	}

	parties, err := f.deps.Store.ListParties(context.Background(), f.env.ID)
	if err != nil {
		t.Fatalf("parties: %v", err)
	}
	for _, p := range parties {
		if p.SigField == "" {
			t.Fatalf("party %q records no drawn box, so the batch places them in the default column",
				p.Name)
		}
		b, ok := byName[p.SigField]
		if !ok {
			t.Fatalf("party %q names box %q, which is not among the drawn boxes", p.Name, p.SigField)
		}
		want := [4]float64{b.Rect[0], b.Rect[1], b.Rect[2], b.Rect[3]}
		found := false
		for _, r := range all {
			if r == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s's drawn box at %v carries no signature; the stamps landed at %v",
				p.Name, want, all)
		}
	}
	if len(all) < len(boxes) {
		t.Fatalf("%d stamps for %d drawn boxes — a party signed outside their box", len(all), len(boxes))
	}
}

func TestAPartyWithNoBoxOfTheirOwnDoesNotShareOne(t *testing.T) {
	// Two boxes, three parties. The third has nothing drawn for them and must fall
	// back to the envelope's column rather than take a rectangle that is already
	// somebody else's signature — two stamps in one rectangle are one illegible
	// signature.
	f := newBatchFixture(t, 3)
	all := drawnSigBoxes(2, 420, partyNamesOf(t, f))
	boxes := all[:2]
	f = newBatchFixtureDrawn(t, 3, "", sigBoxTemplate(t, sampleBytes(t), boxes), boxes)

	f.consent(0, "Alice Adamson")
	f.consent(1, "Berta Brandt")
	f.consent(2, "Cesar Costa")

	out, err := f.runBatch()
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	data, err := f.deps.Store.GetPDF(out.Final)
	if err != nil {
		t.Fatalf("read the signed document: %v", err)
	}
	drawn := map[string]bool{}
	for _, b := range boxes {
		drawn[b.Name] = true
	}
	var rects [][4]float64
	for _, rs := range stampRects(t, data, drawn) {
		rects = append(rects, rs...)
	}
	seen := map[[4]float64]int{}
	for _, r := range rects {
		seen[r]++
	}
	for _, b := range boxes {
		want := [4]float64{b.Rect[0], b.Rect[1], b.Rect[2], b.Rect[3]}
		if seen[want] == 0 {
			t.Fatalf("the box drawn at %v carries no signature: %v", want, rects)
		}
		if seen[want] > 1 {
			t.Fatalf("%d signatures are stamped in the box at %v — one illegible stamp", seen[want], want)
		}
	}
	if len(seen) < 3 {
		t.Fatalf("only %d distinct signature rectangles for 3 parties, want a separate one each: %v",
			len(seen), rects)
	}
}

func TestNothingDrawnKeepsTheDefaultColumn(t *testing.T) {
	// The shape every envelope created before boxes existed has: no boxes, no
	// party's sig_field, and the batch placing signatures down its own column.
	f := newBatchFixture(t, 3)
	f.consent(0, "Alice Adamson")
	f.consent(1, "Berta Brandt")
	f.consent(2, "Cesar Costa")

	out, err := f.runBatch()
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	parties, err := f.deps.Store.ListParties(context.Background(), f.env.ID)
	if err != nil {
		t.Fatalf("parties: %v", err)
	}
	for _, p := range parties {
		if p.SigField != "" {
			t.Fatalf("party %q was given box %q with nothing drawn", p.Name, p.SigField)
		}
	}
	data, err := f.deps.Store.GetPDF(out.Final)
	if err != nil {
		t.Fatalf("read the signed document: %v", err)
	}
	stamps := [][4]float64{}
	for _, rects := range stampRects(t, data, map[string]bool{}) {
		for _, r := range rects {
			// The template this test starts from carries a signature field of
			// its own whose rectangle is empty: nothing was stamped in it, so it
			// is not one of the service's placements.
			if r[2] > r[0] && r[3] > r[1] {
				stamps = append(stamps, r)
			}
		}
	}
	// The names of the stamped fields are synthetic, so the map's order is not
	// the signing order. Sorting by the bottom edge puts them back in it.
	sort.Slice(stamps, func(i, j int) bool { return stamps[i][1] < stamps[j][1] })
	if len(stamps) != 3 {
		t.Fatalf("%d stamped signature boxes, want 3", len(stamps))
	}
	// The default column, measured on the bytes: one box per party up the
	// bottom-left of the last page, at the appearance size the service has
	// always used. The column's shape is the old geometry; only the page it
	// sits on changed, and TestNothingDrawnSignsOnTheLastPage pins that.
	for i, r := range stamps {
		want := [4]float64{signpdf.WidgetX, signpdf.WidgetY + float64(i)*signpdf.WidgetStride,
			signpdf.WidgetX + signpdf.AppearanceWidth,
			signpdf.WidgetY + float64(i)*signpdf.WidgetStride + signpdf.AppearanceHeight}
		if r != want {
			t.Errorf("stamp %d is at %v, want the default column at %v", i, r, want)
		}
	}
}
