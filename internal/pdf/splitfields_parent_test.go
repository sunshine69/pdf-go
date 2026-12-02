package pdf

import (
	"bytes"
	"testing"

	"github.com/benoitkugler/pdf/model"
	"github.com/benoitkugler/pdf/reader"
)

// twoPageRadioGroup builds the shape that broke: a radio group with one option
// per page, so the group itself spans two pages and has to split into two
// groups of two options.
//
// The children matter. A leaf field has no kids, so narrowing it never repoints
// a child at anything, and a mistake in how the narrowed parent is installed
// would be invisible. With kids, the children have to be told who their parent
// is — and that is exactly the pointer a writer turns into /Parent.
func twoPageRadioGroup(t *testing.T) *model.Document {
	t.Helper()
	box := model.Rectangle{Llx: 0, Lly: 0, Urx: 595, Ury: 842}
	doc := &model.Document{}
	for i := 0; i < 2; i++ {
		doc.Catalog.Pages.Kids = append(doc.Catalog.Pages.Kids,
			&model.PageObject{MediaBox: &box, Resources: &model.ResourcesDict{Font: map[model.Name]*model.FontDict{}}})
	}
	flat := doc.Catalog.Pages.Flatten()

	group := &model.FormFieldDict{
		FormFieldInheritable: model.FormFieldInheritable{
			FT: model.FormFieldButton{V: "Off"},
			Ff: model.Radio | model.NoToggleToOff,
			DA: "/Helv 10 Tf 0 g",
		},
	}
	group.T = "lodgement outcome"
	for p := 1; p <= 2; p++ {
		for _, mark := range []string{"Yes", "No"} {
			w := &model.AnnotationDict{
				Subtype: model.AnnotationWidget{},
				BaseAnnotation: model.BaseAnnotation{
					Rect: model.Rectangle{Llx: 20, Lly: model.Fl(700 - float64(p*40)), Urx: 40, Ury: model.Fl(720 - float64(p*40))},
				},
			}
			kid := &model.FormFieldDict{
				FormFieldInheritable: model.FormFieldInheritable{FT: model.FormFieldButton{V: "Off"}},
			}
			kid.T = mark
			kid.Widgets = []model.FormFieldWidget{{AnnotationDict: w}}
			kid.Parent = group
			group.Kids = append(group.Kids, kid)
			flat[p-1].Annots = append(flat[p-1].Annots, w)
		}
	}
	doc.Catalog.AcroForm.Fields = append(doc.Catalog.AcroForm.Fields, group)
	doc.Catalog.AcroForm.DA = "/Helv 10 Tf 0 g"
	return doc
}

// The bug the Designer reported on the bond form, pinned as a claim about bytes.
//
// Narrowing a spanning field used to copy the narrowed subtree over the original
// while its children still pointed at the copy. The copy is not in the tree, so
// the writer's reference cache holds no object number for it and writes
// `/Parent 0 0 R`. Object 0 is not a thing: a reader resolves that parent to
// nothing, so the widget loses the /T and /FT it inherits from it. The box still
// draws on the page, but there is no field behind it — nothing to type into, and
// nothing for the Designer to mark. pdf.js says so out loud on the real bond
// form: `Unimplemented widget field type "null", falling back to base field
// type`, for the "Date the rent for the premises last increased" box.
func TestSplitSharedFieldsWritesParentsThatResolve(t *testing.T) {
	doc := twoPageRadioGroup(t)
	var in bytes.Buffer
	if err := doc.Write(&in, nil); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	out, renames, err := SplitSharedBytes(in.Bytes())
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	if len(renames) == 0 {
		t.Fatal("the group spans two pages and should have split")
	}
	if bytes.Contains(out, []byte("/Parent 0 0 R")) {
		t.Fatal("a widget points at object 0, which does not exist — its field is unreadable")
	}

	// What a reader can actually address. A widget with no name and no
	// resolvable parent renders as a box with no field behind it, which is the
	// complaint: the page looks like a form and is not one.
	reread, _, err := reader.ParsePDFReader(bytes.NewReader(out), reader.Options{})
	if err != nil {
		t.Fatalf("the split document does not re-read: %v", err)
	}
	fields := reread.Catalog.AcroForm.Flatten()
	for _, want := range []string{"lodgement outcome.Yes", "lodgement outcome.No",
		"lodgement outcome p2.Yes", "lodgement outcome p2.No"} {
		got, ok := fields[want]
		if !ok {
			t.Fatalf("%q is not addressable after the split", want)
		}
		if got.Merged.FT == nil {
			t.Fatalf("%q has no field type, so a reader falls back to a base type", want)
		}
	}

	// And every widget still on a page must belong to one of them. A widget left
	// on the page but detached from the field tree is worse than one removed.
	owner := map[*model.AnnotationDict]string{}
	for _, f := range reread.Catalog.AcroForm.Fields {
		qualify(f, "", owner)
	}
	for i, p := range reread.Catalog.Pages.Flatten() {
		for _, w := range p.Annots {
			if _, isWidget := w.Subtype.(model.AnnotationWidget); !isWidget {
				continue
			}
			name, ok := owner[w]
			if !ok {
				t.Fatalf("page %d: widget at %v is on the page but under no field", i+1, w.Rect)
			}
			if _, ok := fields[name]; !ok {
				t.Fatalf("page %d: widget %q is not in the flattened field list", i+1, name)
			}
		}
	}
}

// qualify fills owner with every widget under f, keyed by its qualified name —
// the same rule the reader uses, so a miss here is a name no fill can send.
func qualify(f *model.FormFieldDict, prefix string, owner map[*model.AnnotationDict]string) {
	name := qualifiedName(prefix, f.T)
	for _, w := range f.Widgets {
		owner[w.AnnotationDict] = name
	}
	for _, k := range f.Kids {
		qualify(k, name, owner)
	}
}
