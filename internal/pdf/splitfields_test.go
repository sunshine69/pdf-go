package pdf

import (
	"bytes"
	"os"
	"sort"
	"testing"

	"github.com/benoitkugler/pdf/model"
	"github.com/benoitkugler/pdf/reader"
)

// sharedFieldDoc builds a document with one text field of the given name and a
// widget on each page listed in widgetsOn. This is the bond lodgement shape: the
// same "name" box printed once per lodgement, written as one field with two
// widgets — which is exactly what makes typing in one box fill the other.
func sharedFieldDoc(t *testing.T, name string, pages int, widgetsOn ...int) (*model.Document, map[*model.AnnotationDict]int) {
	t.Helper()
	box := model.Rectangle{Llx: 0, Lly: 0, Urx: 595, Ury: 842}
	doc := &model.Document{}
	for i := 0; i < pages; i++ {
		doc.Catalog.Pages.Kids = append(doc.Catalog.Pages.Kids, &model.PageObject{MediaBox: &box})
	}
	flat := doc.Catalog.Pages.Flatten()

	field := &model.FormFieldDict{
		FormFieldInheritable: model.FormFieldInheritable{FT: model.FormFieldText{}},
	}
	field.T = name
	for _, p := range widgetsOn {
		w := &model.AnnotationDict{
			Subtype: model.AnnotationWidget{},
			BaseAnnotation: model.BaseAnnotation{
				Rect: model.Rectangle{Llx: 20, Lly: 700, Urx: 200, Ury: 720},
			},
		}
		field.Widgets = append(field.Widgets, model.FormFieldWidget{AnnotationDict: w})
		flat[p-1].Annots = append(flat[p-1].Annots, w)
	}
	doc.Catalog.AcroForm.Fields = append(doc.Catalog.AcroForm.Fields, field)
	return doc, fieldPage(doc)
}

// flatNames reports each field's widget count, so a test can tell "the names
// split" from "the widgets actually moved".
func flatNames(doc *model.Document) map[string]int {
	out := map[string]int{}
	for name, f := range doc.Catalog.AcroForm.Flatten() {
		out[name] = countWidgets(f.Field)
	}
	return out
}

func keysOf(m map[string]model.FormFieldInherited) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestSplitSharedFieldsGivesEachPageItsOwnField(t *testing.T) {
	doc, pages := sharedFieldDoc(t, "name", 2, 1, 2)

	renames := SplitSharedFields(doc, pages)
	if len(renames) != 1 {
		t.Fatalf("one second-page copy expected, got %v", renames)
	}
	if renames[0].From != "name" || renames[0].To != "name p2" || renames[0].Page != 2 {
		t.Errorf("rename is %+v, want name -> name p2 on page 2", renames[0])
	}

	got := flatNames(doc)
	if len(got) != 2 || got["name"] != 1 || got["name p2"] != 1 {
		t.Fatalf("two fields with one widget each expected, got %v", got)
	}

	// Each widget must be claimed once. Two fields pointing at the same widget
	// would fill the same box twice and leave the other page blank.
	seen := map[*model.AnnotationDict]int{}
	var walk func(*model.FormFieldDict)
	walk = func(f *model.FormFieldDict) {
		for _, w := range f.Widgets {
			seen[w.AnnotationDict]++
		}
		for _, k := range f.Kids {
			walk(k)
		}
	}
	for _, f := range doc.Catalog.AcroForm.Fields {
		walk(f)
	}
	for w, n := range seen {
		if n != 1 {
			t.Fatalf("widget %p is claimed by %d fields", w, n)
		}
	}
	if len(seen) != 2 {
		t.Fatalf("two widgets expected, counted %d", len(seen))
	}
}

func TestSplitSharedFieldsKeepsThreePagesApart(t *testing.T) {
	doc, pages := sharedFieldDoc(t, "addr", 3, 1, 2, 3)

	if got := len(SplitSharedFields(doc, pages)); got != 2 {
		t.Fatalf("pages 2 and 3 each need a copy, got %d renames", got)
	}
	got := flatNames(doc)
	for _, want := range []string{"addr", "addr p2", "addr p3"} {
		if got[want] != 1 {
			t.Fatalf("%q should exist with one widget, fields are %v", want, got)
		}
	}
}

// A name used twice on the SAME page is one field shown twice — a total repeated
// at the foot of a page. Splitting it would break the match the author wanted,
// and would silently rename a field a fill spec is already addressing.
func TestSplitSharedFieldsLeavesOnePageAlone(t *testing.T) {
	doc, pages := sharedFieldDoc(t, "total", 1, 1, 1)

	if renames := SplitSharedFields(doc, pages); renames != nil {
		t.Fatalf("two widgets on one page are one field, got %v", renames)
	}
	if got := flatNames(doc); got["total"] != 2 {
		t.Fatalf("the field should still carry both widgets, got %v", got)
	}
}

// A field the document never placed on a page cannot be given a page-numbered
// name, since that name would be a guess no fill could send.
func TestSplitSharedFieldsLeavesUnplacedWidgetsAlone(t *testing.T) {
	doc, pages := sharedFieldDoc(t, "orphan", 1, 1)
	field := doc.Catalog.AcroForm.Fields[0]
	// A widget on no page at all: not in any page's /Annots.
	field.Widgets = append(field.Widgets, model.FormFieldWidget{AnnotationDict: &model.AnnotationDict{
		Subtype:        model.AnnotationWidget{},
		BaseAnnotation: model.BaseAnnotation{Rect: model.Rectangle{Llx: 0, Lly: 0, Urx: 10, Ury: 10}},
	}})

	if renames := SplitSharedFields(doc, pages); renames != nil {
		t.Fatalf("one page is one field, got %v", renames)
	}
	if got := flatNames(doc); got["orphan"] != 2 {
		t.Fatalf("the unplaced widget should stay on the original field, got %v", got)
	}
}

// Radio groups keep their options as children. A group with one option per page
// has to split as a whole, or page 2's options would still belong to page 1's
// group and share its value — which is the bug, wearing a hat.
func TestSplitSharedFieldsSplitsRadioKids(t *testing.T) {
	box := model.Rectangle{Llx: 0, Lly: 0, Urx: 595, Ury: 842}
	doc := &model.Document{}
	for i := 0; i < 2; i++ {
		doc.Catalog.Pages.Kids = append(doc.Catalog.Pages.Kids, &model.PageObject{MediaBox: &box})
	}
	flat := doc.Catalog.Pages.Flatten()

	group := &model.FormFieldDict{
		FormFieldInheritable: model.FormFieldInheritable{
			FT: model.FormFieldButton{V: "Off"},
			Ff: model.Radio | model.NoToggleToOff,
		},
	}
	group.T = "Choice"
	for p := 1; p <= 2; p++ {
		for _, mark := range []string{"Yes", "No"} {
			w := &model.AnnotationDict{
				Subtype: model.AnnotationWidget{},
				BaseAnnotation: model.BaseAnnotation{
					Rect: model.Rectangle{Llx: 20, Lly: 700, Urx: 40, Ury: 680},
				},
			}
			kid := &model.FormFieldDict{
				FormFieldInheritable: model.FormFieldInheritable{FT: model.FormFieldButton{V: "Off"}},
			}
			kid.T = mark
			kid.Widgets = []model.FormFieldWidget{{AnnotationDict: w}}
			group.Kids = append(group.Kids, kid)
			flat[p-1].Annots = append(flat[p-1].Annots, w)
		}
	}
	doc.Catalog.AcroForm.Fields = append(doc.Catalog.AcroForm.Fields, group)
	pages := fieldPage(doc)

	renames := SplitSharedFields(doc, pages)
	if len(renames) == 0 {
		t.Fatal("a radio group with widgets on two pages must split")
	}

	// Flatten lists the groups as well as their options: two groups, four options.
	flatten := doc.Catalog.AcroForm.Flatten()
	if len(flatten) != 6 {
		t.Fatalf("two groups of two options expected, got %v", keysOf(flatten))
	}
	for _, want := range []string{"Choice.Yes", "Choice.No", "Choice p2.Yes", "Choice p2.No"} {
		if _, ok := flatten[want]; !ok {
			t.Errorf("%q is missing, fields are %v", want, keysOf(flatten))
		}
	}
	// Each copy of the group must hold both of its own page's options, not one.
	for _, name := range []string{"Choice", "Choice p2"} {
		g := flatten[name].Field
		if len(g.Kids) != 2 || countWidgets(g) != 2 {
			t.Errorf("%q should carry two options, got %d kids / %d widgets", name, len(g.Kids), countWidgets(g))
		}
	}
}

// A document whose field names already collide with the name the split would
// invent must still end up with distinct names, or the fill cannot address both.
func TestSplitSharedFieldsAvoidsNamesInTheDocument(t *testing.T) {
	doc, pages := sharedFieldDoc(t, "name", 2, 1, 2)
	// The author already used the name the suffix would produce.
	other := &model.FormFieldDict{FormFieldInheritable: model.FormFieldInheritable{FT: model.FormFieldText{}}}
	other.T = "name p2"
	other.Widgets = []model.FormFieldWidget{{AnnotationDict: &model.AnnotationDict{
		Subtype:        model.AnnotationWidget{},
		BaseAnnotation: model.BaseAnnotation{Rect: model.Rectangle{Llx: 0, Lly: 0, Urx: 10, Ury: 10}},
	}}}
	flat := doc.Catalog.Pages.Flatten()
	flat[1].Annots = append(flat[1].Annots, other.Widgets[0].AnnotationDict)
	doc.Catalog.AcroForm.Fields = append(doc.Catalog.AcroForm.Fields, other)
	pages = fieldPage(doc)

	renames := SplitSharedFields(doc, pages)
	if len(renames) != 1 {
		t.Fatalf("one rename expected, got %v", renames)
	}
	if renames[0].To == "name p2" {
		t.Fatalf("the split must not reuse a name the document already has: %v", renames)
	}
	if got := flatNames(doc); len(got) != 3 {
		t.Fatalf("three distinct fields expected, got %v", got)
	}
}

// The point of splitting: after it, a fill can be told two different values for
// the two boxes. Everything above is plumbing until a real document round-trips.
// sample2 has no shared names, so this pins the other half — a document with
// nothing to split comes back as the bytes it went in as, because the bytes are a
// sha here and a needless rewrite would orphan a saved drawing.
func TestSplitSharedBytesLeavesASoloFormUntouched(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/sample2.pdf")
	if err != nil {
		t.Skipf("no testdata: %v", err)
	}
	out, renames, err := SplitSharedBytes(raw)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	if len(renames) != 0 {
		t.Fatalf("sample2 has no shared names, got %v", renames)
	}
	if !bytes.Equal(out, raw) {
		t.Fatal("a document with nothing to split must come back byte for byte")
	}
}

func TestSplitSharedBytesRoundTripsATwoPageForm(t *testing.T) {
	box := model.Rectangle{Llx: 0, Lly: 0, Urx: 595, Ury: 842}
	doc := &model.Document{}
	for i := 0; i < 2; i++ {
		doc.Catalog.Pages.Kids = append(doc.Catalog.Pages.Kids,
			&model.PageObject{MediaBox: &box, Resources: &model.ResourcesDict{Font: map[model.Name]*model.FontDict{}}})
	}
	flat := doc.Catalog.Pages.Flatten()
	field := &model.FormFieldDict{
		FormFieldInheritable: model.FormFieldInheritable{FT: model.FormFieldText{}, DA: "/Helv 10 Tf 0 g"},
	}
	field.T = "lodger"
	for i := range flat {
		w := &model.AnnotationDict{
			Subtype: model.AnnotationWidget{},
			BaseAnnotation: model.BaseAnnotation{
				Rect: model.Rectangle{Llx: 60, Lly: model.Fl(700 - float64(i*40)), Urx: 260, Ury: model.Fl(720 - float64(i*40))},
			},
		}
		field.Widgets = append(field.Widgets, model.FormFieldWidget{AnnotationDict: w})
		flat[i].Annots = append(flat[i].Annots, w)
	}
	doc.Catalog.AcroForm.Fields = append(doc.Catalog.AcroForm.Fields, field)
	doc.Catalog.AcroForm.DA = "/Helv 10 Tf 0 g"
	var raw bytes.Buffer
	if err := doc.Write(&raw, nil); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	out, renames, err := SplitSharedBytes(raw.Bytes())
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	if len(renames) != 1 {
		t.Fatalf("one rename expected, got %v", renames)
	}
	ex, err := ExtractBytes(out, "")
	if err != nil {
		t.Fatalf("the split document does not extract: %v", err)
	}
	names := map[string]int{}
	for _, f := range ex.Fields {
		names[f.Name]++
	}
	if len(names) != 2 || names["lodger"] != 1 || names["lodger p2"] != 1 {
		t.Fatalf("two standalone fields expected, got %v", names)
	}
	// Both pages must still be there, or the operator has lost a lodgement.
	if n, err := PageCount(out); err != nil || n != 2 {
		t.Fatalf("pages after split: %d (%v), want 2", n, err)
	}
	if _, _, err := reader.ParsePDFReader(bytes.NewReader(out), reader.Options{}); err != nil {
		t.Fatalf("the split document does not re-read: %v", err)
	}
}
