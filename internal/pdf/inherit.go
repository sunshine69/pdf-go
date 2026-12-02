package pdf

import (
	"strconv"

	"github.com/benoitkugler/pdf/model"
)

// FlattenForWrite makes a parsed document safe to write. Callers that hold a
// *model.Document and write it themselves must call this first.
func FlattenForWrite(doc *model.Document) { flattenInheritance(doc) }

// flattenInheritance gives every widget annotation the entries it needs to stand
// on its own.
//
// A widget is a rectangle; the name, the type and the font live on the field, and
// a field may inherit them from its parent (§12.7.3.2). Inheritance is the whole
// reason a checkbox under a group can be written as two short lines.
//
// This writer cannot keep that promise. It writes the page annotations while it
// walks the pages and only assigns object numbers to the form fields afterwards,
// so a merged widget that names its parent writes `/Parent 0 0 R` — object 0 is
// not a thing, the reference resolves to nothing — and because the name and type
// were inherited from that parent, they are written as nothing either. On the
// rental bond form, "Date the rent for the premises last increased" came out as
// `/Type/Annot /Rect [280.408 538.749 379.81 556.232] /Subtype/Widget /Parent 0 0 R`.
// Acrobat draws the box; a browser reports `Unimplemented widget field type
// "null"` and there is nothing to type into. That is the reported bug: a page
// that looks like a form and is not one.
//
// So the inherited values are copied down onto the field, and the field is lifted
// to the top of the tree under its fully qualified name — the dotted path a reader
// builds by walking down from /Fields, which is also what a fill sends. The parent
// link goes away rather than being written as a broken reference. A group emptied
// this way is dropped, since an object with neither widgets nor children is a
// field no one can name.
//
// What is lost is group behaviour: the options keep their radio flags, so a
// reader still calls them radio buttons and a fill can address each by name, but
// they no longer share a group and so no longer exclude one another in a viewer
// that would have. Every alternative was worse — an unusable box, or a document
// no reader accepts — and the Designer draws its own fields from scratch, so this
// only ever touches a form that arrived from elsewhere.
func flattenInheritance(doc *model.Document) {
	if doc == nil || len(doc.Catalog.AcroForm.Fields) == 0 {
		return
	}
	acro := &doc.Catalog.AcroForm

	var walk func(f *model.FormFieldDict, prefix string, index int, inherited model.FormFieldInheritable)
	walk = func(f *model.FormFieldDict, prefix string, index int, inherited model.FormFieldInheritable) {
		// A field with no /T of its own is numbered by its position, which is what
		// a reader does too — "Group11.1", "Group11.2". Rebuilding that here is how
		// the name a fill sends survives the flattening.
		partial := f.T
		if partial == "" {
			partial = strconv.Itoa(index)
		}
		name := qualifiedName(prefix, partial)
		merged := inherited
		if f.FT != nil {
			merged.FT = f.FT
		}
		if f.DA != "" {
			merged.DA = f.DA
		}
		if f.Q != 0 {
			merged.Q = f.Q
		}
		if f.Ff != 0 {
			merged.Ff = f.Ff
		}

		// Over a copy: lifting a kid out of f.Kids below rewrites that very slice,
		// and ranging over it directly skips whichever kid comes next.
		kids := append([]*model.FormFieldDict(nil), f.Kids...)
		for i, k := range kids {
			walk(k, name, i, merged)
		}

		if f.Parent == nil || len(f.Kids) != 0 || len(f.Widgets) != 1 {
			// Either the writer resolves this one properly — a field with its own
			// object is numbered before its /Parent is read — or it has children of
			// its own and stays where it is.
			return
		}

		// Merged, and about to lose its parent: say everything the parent said.
		if f.FT == nil {
			f.FT = merged.FT
		}
		if f.DA == "" {
			f.DA = merged.DA
		}
		if f.Q == 0 {
			f.Q = merged.Q
		}
		if f.Ff == 0 {
			// /Ff decides what the box *is*: a radio option under a group carries
			// /Radio and /NoToggleToOff on the group. Drop that and the reader calls
			// it a check box, and a checkbox drawn as a radio is a different control.
			f.Ff = merged.Ff
		}
		f.T = name
		f.Parent.Kids = removeField(f.Parent.Kids, f)
		f.Parent = nil
		acro.Fields = append(acro.Fields, f)
	}
	for i, f := range append([]*model.FormFieldDict(nil), acro.Fields...) {
		walk(f, "", i, model.FormFieldInheritable{DA: acro.DA, Q: acro.Q})
	}

	// A group whose options have all been lifted is no longer a field anyone can
	// name, and worse, the writer would emit it with an empty /Kids — `<<>>`,
	// which a reader rejects as "expected number got EndDict", taking the whole
	// document down with it. Drop such groups, and drop them from the group above,
	// which may itself become empty in turn: repeat until nothing changes.
	for {
		empty := map[*model.FormFieldDict]bool{}
		for _, f := range acro.Fields {
			if f != nil && len(f.Kids) == 0 && len(f.Widgets) == 0 {
				empty[f] = true
			}
		}
		if len(empty) == 0 {
			break
		}
		kept := acro.Fields[:0]
		for _, f := range acro.Fields {
			if f == nil || empty[f] {
				continue
			}
			f.Kids = removeFields(f.Kids, empty)
			kept = append(kept, f)
		}
		acro.Fields = kept
	}

}

func removeField(kids []*model.FormFieldDict, f *model.FormFieldDict) []*model.FormFieldDict {
	out := kids[:0]
	for _, k := range kids {
		if k != f {
			out = append(out, k)
		}
	}
	return out
}

func removeFields(kids []*model.FormFieldDict, drop map[*model.FormFieldDict]bool) []*model.FormFieldDict {
	out := kids[:0]
	for _, k := range kids {
		if !drop[k] {
			out = append(out, k)
		}
	}
	return out
}
