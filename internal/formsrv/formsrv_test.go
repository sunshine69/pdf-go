package formsrv

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/sunshine69/pdf-go/internal/schema"
)

func sample(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "sample2.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func textName(t *testing.T, sch schema.FormSchema) string {
	t.Helper()
	for _, f := range sch.Fields {
		if f.Type == schema.TypeText && f.Name != "" {
			return f.Name
		}
	}
	t.Fatal("the fixture has no text field")
	return ""
}

// Extract answers the workbench's first question, and carries the geometry a
// browser needs to place a control.
func TestExtractListsFieldsAndPages(t *testing.T) {
	ex, err := Extract(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	if ex.Pages < 1 {
		t.Fatalf("pages %d", ex.Pages)
	}
	if len(ex.Fields) == 0 {
		t.Fatal("no fields")
	}
	if ex.Fieldless {
		t.Fatal("fieldless on a document with fields")
	}
	for _, f := range ex.Fields {
		if f.Name == "" {
			t.Fatalf("field without a name: %+v", f)
		}
		if f.Type == "" {
			t.Fatalf("field %q has no type", f.Name)
		}
	}
}

// A document with no AcroForm is an answer, not an error.

// The panel needs two things a flat name list cannot give it: a radio kid has
// to be sent under its group name, and a multi-select has to show the selection
// it already has. Both come out of fieldsOf, and neither is visible in a name.
func TestFieldsOfCarriesGroupAndValues(t *testing.T) {
	sch := schema.FormSchema{Fields: []schema.Field{
		{Name: "radio", Type: schema.TypeRadio},
		{Name: "radio.a", Type: schema.TypeRadio, Options: []string{"/A"}},
		{Name: "radio.b", Type: schema.TypeRadio, Options: []string{"/B"}},
		{Name: "list", Type: schema.TypeChoice, Options: []string{"a", "b", "c"},
			Flags: []string{"multiSelect"}, Values: []string{"a", "c"}},
	}}
	fields := fieldsOf(sch)
	by := map[string]Field{}
	for _, f := range fields {
		by[f.Name] = f
	}
	if by["radio.a"].Group != "radio" {
		t.Errorf("kid group = %q, want radio", by["radio.a"].Group)
	}
	if by["radio"].Group != "" {
		t.Errorf("group field group = %q, want empty — a field with no dot is its own group", by["radio"].Group)
	}
	if len(by["list"].Values) != 2 || by["list"].Values[1] != "c" {
		t.Errorf("multi-select values = %v, want [a c]", by["list"].Values)
	}
	found := false
	for _, fl := range by["list"].Flags {
		if fl == "multiSelect" {
			found = true
		}
	}
	if !found {
		t.Error("multiSelect flag did not survive the flatten")
	}
}
func TestExtractFieldlessIsNotAnError(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	offsets := []int{}
	for i, body := range []string{
		"<</Type/Catalog/Pages 2 0 R>>",
		"<</Type/Pages/Kids[3 0 R]/Count 1>>",
		"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>",
	} {
		offsets = append(offsets, buf.Len())
		if _, err := buf.WriteString(itoa(i+1) + " 0 obj\n" + body + "\nendobj\n"); err != nil {
			t.Fatal(err)
		}
	}
	start := buf.Len()
	buf.WriteString("xref\n0 4\n0000000000 65535 f \n")
	for _, off := range offsets {
		buf.WriteString(pad(off) + " 00000 n \n")
	}
	buf.WriteString("trailer\n<</Size 4/Root 1 0 R>>\nstartxref\n" + itoa(start) + "\n%%EOF\n")

	ex, err := Extract(buf.Bytes())
	if err != nil {
		t.Fatalf("fieldless extract: %v", err)
	}
	if len(ex.Fields) != 0 {
		t.Fatalf("fields %v, want none", ex.Fields)
	}
	if !ex.Fieldless {
		t.Fatal("fieldless flag false")
	}
	if ex.Pages != 1 {
		t.Fatalf("pages %d, want 1", ex.Pages)
	}
}

// Garbage is an error rather than an empty field list, so the workbench can
// say "this is not a PDF" instead of "nothing to fill".
func TestExtractRefusesNonPDF(t *testing.T) {
	if _, err := Extract([]byte("not a pdf at all")); err == nil {
		t.Fatal("no error for a non-PDF upload")
	}
}

// Fill is the strict fill create runs: the values come back in the report and
// in the re-extracted schema, and a name the document does not have fails.
func TestFillAppliesAndReports(t *testing.T) {
	tpl := sample(t)
	sch, err := extractBytes(tpl)
	if err != nil {
		t.Fatal(err)
	}
	name := textName(t, sch)

	prev, err := Fill(tpl, schema.FillSpec{Values: schema.SetValues{name: "Filled"}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(prev.PDF, []byte("%PDF-1")) {
		t.Fatalf("output is not a PDF: %q", prev.PDF[:8])
	}
	if len(prev.Report.Applied) != 1 || prev.Report.Applied[0] != name {
		t.Fatalf("applied %v, want %q", prev.Report.Applied, name)
	}
	if prev.Pages < 1 {
		t.Fatalf("pages %d", prev.Pages)
	}
	found := false
	for _, f := range prev.Filled.Fields {
		if f.Name == name {
			found = true
			if f.Value != "Filled" {
				t.Fatalf("field %q holds %q after the fill", name, f.Value)
			}
		}
	}
	if !found {
		t.Fatalf("re-extracted schema lost %q", name)
	}
}

func TestFillRefusesUnknownFieldAndEmptySpec(t *testing.T) {
	tpl := sample(t)
	if _, err := Fill(tpl, schema.FillSpec{Values: schema.SetValues{"NoSuchField": "x"}}); err == nil {
		t.Fatal("unknown field name accepted")
	}
	if _, err := Fill(tpl, schema.FillSpec{}); err == nil {
		t.Fatal("empty fill accepted")
	}
	if _, err := Fill([]byte("plain text"), schema.FillSpec{Values: schema.SetValues{"a": "b"}}); err == nil {
		t.Fatal("non-PDF accepted")
	}
}

func TestIsPDFNeedsTheHeader(t *testing.T) {
	for _, tc := range []struct {
		in   []byte
		want bool
	}{
		{[]byte("%PDF-1.7\n"), true},
		{[]byte("%PDF-1"), true},
		{[]byte("%PDF\n"), false}, // four bytes are not enough
		{[]byte("%PDF-"), false},  // five are not enough either
		{[]byte("PDF-1.7\n"), false},
		{nil, false},
	} {
		if got := IsPDF(tc.in); got != tc.want {
			t.Fatalf("IsPDF(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// The oversized check is the workbench's own ceiling, and it is checked before
// the document is parsed so a large upload costs a comparison, not a parse.
func TestExtractRefusesOversized(t *testing.T) {
	big := append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte(" "), MaxTemplateBytes+1)...)
	if _, err := Extract(big); err == nil {
		t.Fatal("no error over the limit")
	}
	if _, err := Fill(big, schema.FillSpec{Values: schema.SetValues{"a": "b"}}); err == nil {
		t.Fatal("no error over the limit on fill")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for n > 0 {
		d = append([]byte{byte('0' + n%10)}, d...)
		n /= 10
	}
	return string(d)
}

func pad(n int) string {
	s := itoa(n)
	for len(s) < 10 {
		s = "0" + s
	}
	return s
}
