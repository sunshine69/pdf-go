package pdf

import (
	"bytes"
	"testing"

	"github.com/benoitkugler/pdf/model"
	"github.com/benoitkugler/pdf/reader"
)

// A drawn box whose value came from the box, not from the fill request, still
// has to be readable in the document the parties are sent.
//
// The designer writes a box's typed text as the field's default value, so that
// value is never part of the envelope's fill spec. FillDoc only paints
// appearances for the names it was asked to fill and then asserts
// /NeedAppearances false — which tells every viewer "the appearances in the
// file are complete". A widget with a /V, no /AP, and that flag off draws an
// empty box. The symptom as reported: the custom field shows in the designer
// (pdf.js builds the appearance itself, from the AcroForm's /DA), and shows
// nothing in the PDF attached to the email.
func TestFillDocPaintsAFieldValueThatWasNotRequested(t *testing.T) {
	base := fieldlessFrom(t, "../../testdata/sample4.pdf")
	fielded, err := Fielded(base, []DrawnField{
		{Name: "Site notes", Page: 1, Rect: [4]float64{72, 660, 292, 682}, Text: "inspection Tuesday"},
		{Name: "Lessor name", Page: 1, Rect: [4]float64{72, 700, 292, 722}},
	})
	if err != nil {
		t.Fatalf("fielded: %v", err)
	}

	doc, _, err := reader.ParsePDFReader(bytes.NewReader(fielded), reader.Options{})
	if err != nil {
		t.Fatalf("reparse fielded: %v", err)
	}
	schemaData, err := ExtractBytes(fielded, "")
	if err != nil {
		t.Fatalf("extract fielded: %v", err)
	}

	// Fill a different name. "Site notes" is never mentioned.
	applied, _, err := FillDoc(&doc, schemaData.Fields, map[string]any{
		"Lessor name": "Asteroid Ltd",
	}, false)
	if err != nil {
		t.Fatalf("fill: %v", err)
	}
	if len(applied) == 0 {
		t.Fatal("the requested field was not applied")
	}

	var out bytes.Buffer
	if err := doc.Write(&out, nil); err != nil {
		t.Fatalf("write: %v", err)
	}

	got, _, err := reader.ParsePDFReader(bytes.NewReader(out.Bytes()), reader.Options{})
	if err != nil {
		t.Fatalf("reparse filled: %v", err)
	}
	for _, f := range got.Catalog.AcroForm.Fields {
		if f == nil || f.T != "Site notes" {
			continue
		}
		ft, ok := f.FT.(model.FormFieldText)
		if !ok {
			t.Fatalf("the drawn field is %T, want a text field", f.FT)
		}
		if ft.V != "inspection Tuesday" {
			t.Errorf("the drawn field holds %q, want %q", ft.V, "inspection Tuesday")
		}
		n := 0
		for _, w := range f.Widgets {
			if w.AP != nil {
				n += len(w.AP.N)
			}
		}
		if n == 0 {
			t.Error("the drawn field holds a value with no appearance to draw: it renders blank")
		}
		return
	}
	t.Fatal("the drawn field is gone from the filled document")
}

// The flag has to match the file. Leaving /NeedAppearances true is the safe
// half of the rule: a viewer then draws whatever value a field holds rather
// than trusting an appearance that was never laid out.
func TestFillDocOnlyClaimsCompleteAppearances(t *testing.T) {
	base := fieldlessFrom(t, "../../testdata/sample4.pdf")
	doc, _, err := reader.ParsePDFReader(bytes.NewReader(base), reader.Options{})
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	schemaData, err := ExtractBytes(base, "")
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if _, _, err := FillDoc(&doc, schemaData.Fields, map[string]any{}, false); err != nil {
		t.Fatalf("fill with nothing: %v", err)
	}
	// Nothing was filled and the document has no fields at all, so there is
	// nothing left unpainted. Claiming otherwise would make a viewer rebuild
	// appearances the original author already laid out.
	if got := doc.Catalog.AcroForm.NeedAppearances; got {
		t.Error("/NeedAppearances is true with nothing to paint")
	}
}
