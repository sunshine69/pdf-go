package pdf

// Spike for step 17 §7 step 5 ("fielded"). Nothing here is production code.
// It answers one question with a build rather than an argument:
//
//	can this codebase draw a NEW AcroForm field, at a rectangle the operator
//	drew, onto a PDF that arrived with no AcroForm at all — and have the
//	extract path see exactly what was drawn?
//
// If it round-trips, the designer's premise holds and the rest of step 17 is UI
// work. If it does not, §7 step 5 is the risk and needs rethinking before any
// drawing code is written.
//
// Run: go test -count=1 -run TestSpikeFielded -v ./internal/pdf

import (
	"bytes"
	"os"
	"testing"

	"github.com/benoitkugler/pdf/formfill"
	"github.com/benoitkugler/pdf/model"
	"github.com/benoitkugler/pdf/reader"

	"github.com/sunshine69/pdf-go/internal/schema"
)

type drawnBox struct {
	Name string
	Page int
	Rect [4]float64 // llx, lly, urx, ury in PDF points
	Text string
}

func parseSpike(t *testing.T, raw []byte) *model.Document {
	t.Helper()
	doc, _, err := reader.ParsePDFReader(bytes.NewReader(raw), reader.Options{})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return &doc
}

func writeSpike(t *testing.T, doc *model.Document) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := doc.Write(&out, nil); err != nil {
		t.Fatalf("write: %v", err)
	}
	return out.Bytes()
}

// fieldlessFrom removes the AcroForm from a fixture. Every fixture in testdata
// carries fields (sample1=65, sample2=18, sample3=258, sample4=108), so there is
// no fieldless file to check in; deriving one is honest because the AcroForm is
// the only thing being removed.
func fieldlessFrom(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	doc := parseSpike(t, raw)
	doc.Catalog.AcroForm = model.AcroForm{}
	return writeSpike(t, doc)
}

// addDrawnFields is the spike's stand-in for the designer's Save step: build an
// AcroForm from nothing and put one text field at each drawn rect.
func addDrawnFields(t *testing.T, pdfBytes []byte, boxes []drawnBox) []byte {
	t.Helper()
	doc := parseSpike(t, pdfBytes)
	pages := doc.Catalog.Pages.Flatten()

	acro := &model.AcroForm{DA: "/Helv 10 Tf 0 g"}
	for _, b := range boxes {
		if b.Page < 1 || b.Page > len(pages) {
			t.Fatalf("box %q on page %d, document has %d", b.Name, b.Page, len(pages))
		}
		page := pages[b.Page-1]

		field := &model.FormFieldDict{
			FormFieldInheritable: model.FormFieldInheritable{
				FT: model.FormFieldText{V: b.Text},
				DA: "/Helv 10 Tf 0 g",
			},
		}
		field.T = b.Name

		widget := &model.AnnotationDict{
			Subtype: model.AnnotationWidget{},
			BaseAnnotation: model.BaseAnnotation{
				Rect: model.Rectangle{
					Llx: model.Fl(b.Rect[0]), Lly: model.Fl(b.Rect[1]),
					Urx: model.Fl(b.Rect[2]), Ury: model.Fl(b.Rect[3]),
				},
			},
		}

		field.Widgets = []model.FormFieldWidget{{AnnotationDict: widget}}
		page.Annots = append(page.Annots, widget)
		acro.Fields = append(acro.Fields, field)
	}
	doc.Catalog.AcroForm = *acro
	return writeSpike(t, doc)
}

func TestSpikeFieldedRoundTrip(t *testing.T) {
	base := fieldlessFrom(t, "../../testdata/sample4.pdf")
	s0, err := ExtractBytes(base, "")
	if err != nil {
		t.Fatalf("extract from fieldless: %v", err)
	}
	if len(s0.Fields) != 0 {
		t.Fatalf("the fieldless starting point has %d fields", len(s0.Fields))
	}
	t.Logf("starting point: %d fields, %d pages", len(s0.Fields), len(s0.Pages))

	boxes := []drawnBox{
		{Name: "customer_name", Page: 1, Rect: [4]float64{72, 700, 292, 722}, Text: "Asteroid Ltd"},
		{Name: "job_reference", Page: 1, Rect: [4]float64{72, 650, 292, 672}, Text: "JOB-4471"},
	}
	if len(s0.Pages) >= 2 {
		boxes = append(boxes, drawnBox{Name: "second_page_note", Page: 2, Rect: [4]float64{90, 600, 500, 640}, Text: "page two"})
	}

	fielded := addDrawnFields(t, base, boxes)
	s1, err := ExtractBytes(fielded, "")
	if err != nil {
		t.Fatalf("extract from fielded: %v", err)
	}

	got := map[string]schema.Field{}
	for _, f := range s1.Fields {
		got[f.Name] = f
	}
	for _, b := range boxes {
		f, ok := got[b.Name]
		if !ok {
			t.Fatalf("extract did not see %q; it saw %d fields", b.Name, len(s1.Fields))
		}
		if f.Type != "text" {
			t.Errorf("%s type = %q, want text", b.Name, f.Type)
		}
		if len(f.Rect) != 4 || f.Rect[0] != b.Rect[0] || f.Rect[3] != b.Rect[3] {
			t.Errorf("%s rect = %v, drawn %v", b.Name, f.Rect, b.Rect)
		}
		if f.Page != b.Page {
			t.Errorf("%s page = %d, drawn %d", b.Name, f.Page, b.Page)
		}
	}
	t.Logf("round trip: drew %d, extract reported %d", len(boxes), len(s1.Fields))

	// The other gate the designer must clear: Create refuses a document whose
	// extract carries no fillable field. These bytes must pass it.
	if n := countFillableForSpike(s1.Fields); n != len(boxes) {
		t.Fatalf("fillable count = %d, want %d (Create would reject these bytes)", n, len(boxes))
	}
}

// countFillableForSpike restates signfill.CountFillable, which is what Create
// actually calls. It is copied rather than called because signfill already
// imports this package, so calling it back would be a cycle. The list is an
// allowlist, not a denylist — a type nobody added to it does not count as
// fillable, which is exactly why the copy has to be kept in step by hand.
func countFillableForSpike(fields []schema.Field) int {
	n := 0
	for _, f := range fields {
		switch f.Type {
		case schema.TypeText, schema.TypeCheckbox, schema.TypeRadio,
			schema.TypeChoice, schema.TypeCombo:
			n++
		}
	}
	return n
}

// The designer's promise is that an operator-drawn box is a field in every
// sense, so the ordinary fill path must be able to write a value into it. That
// is the other half of the premise, and it is the half the sign-off depends on:
// if fill can write into a drawn field, the envelope flow needs no new code.
func TestSpikeDrawnFieldFills(t *testing.T) {
	base := fieldlessFrom(t, "../../testdata/sample4.pdf")
	boxes := []drawnBox{
		{Name: "customer_name", Page: 1, Rect: [4]float64{72, 700, 292, 722}, Text: ""},
		{Name: "job_reference", Page: 1, Rect: [4]float64{72, 650, 292, 672}, Text: ""},
	}
	fielded := addDrawnFields(t, base, boxes)

	doc, _, err := reader.ParsePDFReader(bytes.NewReader(fielded), reader.Options{})
	if err != nil {
		t.Fatalf("reparse fielded: %v", err)
	}

	fdf := formfill.FDFDict{
		Fields: []formfill.FDFField{
			{Values: formfill.Values{V: formfill.FDFText("Asteroid Ltd")}, T: "customer_name"},
			{Values: formfill.Values{V: formfill.FDFText("JOB-4471")}, T: "job_reference"},
		},
	}
	if err := formfill.FillForm(&doc, fdf, false); err != nil {
		t.Fatalf("fill the drawn fields: %v", err)
	}
	filled := writeSpike(t, &doc)

	s2, err := ExtractBytes(filled, "")
	if err != nil {
		t.Fatalf("extract after fill: %v", err)
	}
	values := map[string]string{}
	for _, f := range s2.Fields {
		values[f.Name] = f.Value
	}
	for name, want := range map[string]string{"customer_name": "Asteroid Ltd", "job_reference": "JOB-4471"} {
		if values[name] != want {
			t.Errorf("%s value = %q, want %q", name, values[name], want)
		}
	}
	t.Logf("fill wrote into drawn fields: %d fields, %d pages (extract was used to confirm the shape)",
		len(s2.Fields), len(s2.Pages))
}
