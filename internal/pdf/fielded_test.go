package pdf

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/benoitkugler/pdf/formfill"
	"github.com/benoitkugler/pdf/reader"
)

// A drawn box has to take a value addressed by its name.
//
// Extract seeing the field is necessary and not sufficient: what an envelope
// does with a template is fill it, by name, from the create request. A field the
// extractor lists but the filler cannot find would show in the workbench, be
// accepted by a strict create, and then come out of the batch blank — a failure
// with no error anywhere in it.
func TestFieldedDrawnFieldAcceptsAFillByName(t *testing.T) {
	base := fieldlessFrom(t, "../../testdata/sample4.pdf")
	out, err := Fielded(base, []DrawnField{
		{Name: "Lessor name", Page: 1, Rect: [4]float64{72, 700, 292, 722}},
	})
	if err != nil {
		t.Fatalf("fielded: %v", err)
	}
	doc, _, err := reader.ParsePDFReader(bytes.NewReader(out), reader.Options{})
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	fdf := formfill.FDFDict{Fields: []formfill.FDFField{
		{Values: formfill.Values{V: formfill.FDFText("Asteroid Ltd")}, T: "Lessor name"},
	}}
	if err := formfill.FillForm(&doc, fdf, false); err != nil {
		t.Fatalf("fill the drawn field: %v", err)
	}
	var filled bytes.Buffer
	if err := doc.Write(&filled, nil); err != nil {
		t.Fatalf("write: %v", err)
	}
	s, err := ExtractBytes(filled.Bytes(), "")
	if err != nil {
		t.Fatalf("extract filled: %v", err)
	}
	for _, f := range s.Fields {
		if f.Name == "Lessor name" && f.Value != "Asteroid Ltd" {
			t.Errorf("the drawn field holds %q, want %q", f.Value, "Asteroid Ltd")
		}
	}
}

// Drawing a field has to produce a field, not a picture of one.
//
// The designer's promise is that a box dragged onto a page becomes something a
// signer can type into and a fill can address by name. That only holds if the
// bytes carry a real AcroForm entry, so the test asks the extractor — the same
// code the workbench and the CLI use — what it can see, rather than counting
// objects in the file.

func TestFieldedTurnsBoxesIntoFillableFields(t *testing.T) {
	base := fieldlessFrom(t, "../../testdata/sample4.pdf")

	// Prove the premise before testing the fix: with the AcroForm removed there
	// is nothing to fill, which is the whole reason the designer exists.
	before, err := ExtractBytes(base, "")
	if err != nil {
		t.Fatalf("extract fieldless: %v", err)
	}
	if n := countFillableForSpike(before.Fields); n != 0 {
		t.Fatalf("the fieldless fixture has %d fillable fields, want 0", n)
	}

	out, err := Fielded(base, []DrawnField{
		{Name: "Text Field 1", Page: 1, Rect: [4]float64{60, 700, 260, 724}, Text: "Kaykraft Pty Ltd"},
		{Name: "Lessor address", Page: 2, Rect: [4]float64{60, 640, 460, 688}},
	})
	if err != nil {
		t.Fatalf("fielded: %v", err)
	}

	after, err := ExtractBytes(out, "")
	if err != nil {
		t.Fatalf("extract fielded: %v", err)
	}
	if n := countFillableForSpike(after.Fields); n != 2 {
		t.Fatalf("extract sees %d fillable fields, want 2", n)
	}

	// Names, pages and rects: the three things an operator drew and a signer
	// needs to find them again.
	want := map[string]struct {
		page int
		rect [4]float64
	}{
		"Text Field 1":   {1, [4]float64{60, 700, 260, 724}},
		"Lessor address": {2, [4]float64{60, 640, 460, 688}},
	}
	for _, f := range after.Fields {
		w, ok := want[f.Name]
		if !ok {
			t.Errorf("extract reports an unexpected field %q", f.Name)
			continue
		}
		if f.Page != w.page {
			t.Errorf("%q is on page %d, want page %d", f.Name, f.Page, w.page)
		}
		if len(f.Rect) != 4 || !reflect.DeepEqual(f.Rect, w.rect[:]) {
			t.Errorf("%q has rect %v, want %v", f.Name, f.Rect, w.rect[:])
		}
		delete(want, f.Name)
	}
	for name := range want {
		t.Errorf("%q was drawn but extract does not see it", name)
	}
}

func TestFieldedKeepsTheFieldsADocumentAlreadyHad(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/sample2.pdf")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	had, err := ExtractBytes(raw, "")
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	before := countFillableForSpike(had.Fields)
	if before == 0 {
		t.Fatal("sample2 has no fields; this test needs a filled fixture")
	}

	out, err := Fielded(raw, []DrawnField{
		{Name: "Date line", Page: 1, Rect: [4]float64{60, 60, 200, 84}},
	})
	if err != nil {
		t.Fatalf("fielded: %v", err)
	}
	after, err := ExtractBytes(out, "")
	if err != nil {
		t.Fatalf("extract fielded: %v", err)
	}
	// Extending, not replacing. Dropping the AcroForm the document shipped with
	// would be the quiet disaster here: the operator adds a date line and loses
	// the eighteen fields the form was built from.
	if got := countFillableForSpike(after.Fields); got != before+1 {
		t.Errorf("document has %d fillable fields after drawing one, want %d", got, before+1)
	}
}

func TestFieldedRefusesWhatItCannotDraw(t *testing.T) {
	base := fieldlessFrom(t, "../../testdata/sample4.pdf")

	// Every one of these is an operator or JSON mistake that would otherwise
	// write a broken document and report success.
	for _, tc := range []struct {
		name  string
		field DrawnField
		wants string
	}{
		{"page past the end", DrawnField{Name: "X", Page: 9999, Rect: [4]float64{0, 0, 50, 20}}, "page"},
		{"page zero", DrawnField{Name: "X", Page: 0, Rect: [4]float64{0, 0, 50, 20}}, "page"},
		{"no name", DrawnField{Name: "", Page: 1, Rect: [4]float64{0, 0, 50, 20}}, "name"},
		{"inverted rect", DrawnField{Name: "X", Page: 1, Rect: [4]float64{100, 100, 50, 20}}, "rectangle"},
	} {
		if _, err := Fielded(base, []DrawnField{tc.field}); err == nil {
			t.Errorf("%s: accepted, and the document would have been wrong", tc.name)
		} else if !strings.Contains(err.Error(), tc.wants) {
			t.Errorf("%s: error %q does not name %q", tc.name, err, tc.wants)
		}
	}

	// A name the document already owns. Two fields with one name are one field to
	// every viewer, and the last one silently wins.
	dup := DrawnField{Name: "Dup", Page: 1, Rect: [4]float64{60, 700, 260, 724}}
	if _, err := Fielded(base, []DrawnField{dup, dup}); err == nil {
		t.Error("accepted two drawn fields with the same name")
	} else if !strings.Contains(err.Error(), "already exists") {
		t.Errorf("duplicate name error %q does not say so", err)
	}
}

func TestFieldedWithNothingDrawnReturnsTheSameBytes(t *testing.T) {
	base := fieldlessFrom(t, "../../testdata/sample4.pdf")
	out, err := Fielded(base, nil)
	if err != nil {
		t.Fatalf("fielded: %v", err)
	}
	// Byte for byte. The bytes of a document are its identity in this system —
	// a store keyed by sha256 — so a save that drew nothing must not produce a
	// new hash for the same form.
	if !bytes.Equal(out, base) {
		t.Errorf("drawing nothing changed the bytes: %d in, %d out", len(base), len(out))
	}
}
