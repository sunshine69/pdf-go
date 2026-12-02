package pdf

import (
	"bytes"
	"fmt"
	"strconv"

	"github.com/benoitkugler/pdf/model"
	"github.com/benoitkugler/pdf/reader"
)

// FieldRename is one field the splitter gave its own name, so the caller can
// tell an operator which box on the page is now which.
type FieldRename struct {
	From string `json:"from"`
	To   string `json:"to"`
	Page int    `json:"page"`
}

// SplitSharedFields gives every page its own copy of a field the document shares.
//
// The shape that needs this: a two-page form for filing two lodgements, where
// the author put a "name" box on each page and named both of them "name". That
// is not sloppy authoring, it is the spec working — one field, two widgets, one
// value — and a reader that follows the spec faithfully reproduces the
// consequence in the browser: type in page 1 and page 2 fills in too, because it
// is one field with one value shown twice.
//
// An operator looking at that cannot see the sharing, cannot break it, and
// cannot use the document for the thing it was printed to do. So the sharing is
// broken at upload: the widgets under a field are grouped by the page they sit
// on, the first page reached keeps the field and its name, and every later page
// gets its own copy of the field carrying its own part of the subtree. A radio
// group with one option per page splits as a whole, so two pages of Yes/No become
// two groups of two rather than one group of four sharing a value.
//
// What is deliberately left alone:
//   - a name used twice on the SAME page, which is one field shown twice — a
//     total repeated at the foot of a page — and is meant to match;
//   - a widget on no page we can identify, since inventing a page number would
//     invent a name no fill can send; it stays on the original field;
//   - the field's attributes, which each copy carries as the original did, so a
//     required box on page 1 is a required box on page 2.
//
// The document is changed in place; the renames are what the caller reports.
// Callers must re-extract their field list afterwards: the names the browser will
// be told are no longer the names in the file as uploaded.
func SplitSharedFields(doc *model.Document, annotPage map[*model.AnnotationDict]int) []FieldRename {
	// A pointer into the catalog: a copy of AcroForm would make the appends
	// below invisible to the document that is being written out.
	acro := &doc.Catalog.AcroForm
	if len(acro.Fields) == 0 {
		return nil
	}

	taken := map[string]bool{}
	for _, f := range acro.Fields {
		collectFieldNames(f, "", taken)
	}

	// The bound is read once. A split appends to acro.Fields, and a copy holding
	// one page's widgets is finished work — re-walking it would be harmless but
	// would make "how many fields did this touch" wrong.
	n := len(acro.Fields)
	var out []FieldRename
	for i := 0; i < n; i++ {
		out = append(out, splitFieldTree(acro.Fields[i], "", annotPage, acro, taken)...)
	}
	return out
}

// collectFieldNames fills the taken set with every qualified name in the tree,
// which is what a new name has to avoid. The reader qualifies names the same way
// — parent, dot, partial — so the two agree by following the same rule.
func collectFieldNames(f *model.FormFieldDict, prefix string, taken map[string]bool) {
	if f == nil {
		return
	}
	name := qualifiedName(prefix, f.T)
	taken[name] = true
	for _, k := range f.Kids {
		collectFieldNames(k, name, taken)
	}
}

func qualifiedName(prefix, partial string) string {
	if prefix == "" {
		return partial
	}
	if partial == "" {
		return prefix
	}
	return prefix + "." + partial
}

func splitFieldTree(f *model.FormFieldDict, prefix string, annotPage map[*model.AnnotationDict]int,
	acro *model.AcroForm, taken map[string]bool) []FieldRename {
	if f == nil {
		return nil
	}
	name := qualifiedName(prefix, f.T)

	if pages := subtreePages(f, annotPage); len(pages) > 1 {
		out := splitByPage(f, prefix, name, pages, annotPage, acro, taken)
		// The original now holds one page's widgets, so there is nothing deeper
		// left to split. Returning here is correct, not merely fast.
		return out
	}

	// A snapshot: a split below appends a sibling to f.Kids, and that sibling is
	// finished work.
	kids := append([]*model.FormFieldDict(nil), f.Kids...)
	var out []FieldRename
	for _, k := range kids {
		out = append(out, splitFieldTree(k, name, annotPage, acro, taken)...)
	}
	return out
}

// subtreePages returns the pages the widgets under f sit on, in first-seen
// order. Order matters: it decides which page keeps the original name.
func subtreePages(f *model.FormFieldDict, annotPage map[*model.AnnotationDict]int) []int {
	var pages []int
	seen := map[int]bool{}
	var walk func(*model.FormFieldDict)
	walk = func(n *model.FormFieldDict) {
		if n == nil {
			return
		}
		for _, w := range n.Widgets {
			if w.AnnotationDict == nil {
				continue
			}
			p, ok := annotPage[w.AnnotationDict]
			if !ok || p < 1 || seen[p] {
				continue
			}
			seen[p] = true
			pages = append(pages, p)
		}
		for _, k := range n.Kids {
			walk(k)
		}
	}
	walk(f)
	return pages
}

// splitByPage carves the subtree under f into one field per page. f itself keeps
// the first page's part and the original name; each later page gets a copy with a
// page-numbered partial name, hung off the same parent.
func splitByPage(f *model.FormFieldDict, prefix, qualified string, pages []int,
	annotPage map[*model.AnnotationDict]int, acro *model.AcroForm, taken map[string]bool) []FieldRename {

	// Read the whole subtree before f is narrowed to one page, or the later
	// copies would be cut from what page 1 already took.
	source := *f
	source.Kids = append([]*model.FormFieldDict(nil), f.Kids...)

	restrictInto(f, &source, pages[0], annotPage)

	var out []FieldRename
	for _, p := range pages[1:] {
		partial := uniquePartial(prefix, source.T, p, taken)
		clone := restrictSubtree(&source, p, annotPage)
		clone.T = partial
		clone.Parent = f.Parent
		if f.Parent != nil {
			f.Parent.Kids = append(f.Parent.Kids, clone)
		} else {
			acro.Fields = append(acro.Fields, clone)
		}
		out = append(out, FieldRename{From: qualified, To: qualifiedName(prefix, partial), Page: p})
	}
	return out
}

// restrictInto narrows f in place down to the widgets sitting on page.
//
// It writes through f instead of handing back a copy, and that is the whole
// reason it exists: a copy leaves the children it hangs under f pointing at the
// copy, and the copy is a struct nobody writes out. The writer looks the parent
// field up in its reference cache, finds nothing, and emits `/Parent 0 0 R` —
// object 0 does not exist, so a reader resolves the parent to nothing and the
// widget loses the /T and /FT it inherits. pdf.js then draws a box on the page
// with no field behind it: nothing to type into, and nothing for the Designer to
// overlay a marker on. Narrowing in place keeps the children aimed at the field
// that is actually registered in the tree.
func restrictInto(f *model.FormFieldDict, src *model.FormFieldDict, page int, annotPage map[*model.AnnotationDict]int) {
	var widgets []model.FormFieldWidget
	for _, w := range src.Widgets {
		if w.AnnotationDict == nil {
			continue
		}
		if p, ok := annotPage[w.AnnotationDict]; ok && p == page {
			widgets = append(widgets, w)
		}
	}
	var kids []*model.FormFieldDict
	for _, k := range src.Kids {
		r := restrictSubtree(k, page, annotPage)
		if countWidgets(r) == 0 {
			continue
		}
		r.Parent = f
		kids = append(kids, r)
	}
	*f = *src
	f.Widgets = widgets
	f.Kids = kids
}

// restrictSubtree returns a copy of the subtree holding only the widgets that sit
// on page, and only the children that still have one. The caller assigns the
// name; everything else is inherited exactly as the original had it.
func restrictSubtree(f *model.FormFieldDict, page int, annotPage map[*model.AnnotationDict]int) *model.FormFieldDict {
	out := *f
	out.Widgets = nil
	for _, w := range f.Widgets {
		if w.AnnotationDict == nil {
			continue
		}
		if p, ok := annotPage[w.AnnotationDict]; ok && p == page {
			out.Widgets = append(out.Widgets, w)
		}
	}
	out.Kids = nil
	for _, k := range f.Kids {
		r := restrictSubtree(k, page, annotPage)
		if countWidgets(r) == 0 {
			continue
		}
		r.Parent = &out
		out.Kids = append(out.Kids, r)
	}
	return &out
}

func countWidgets(f *model.FormFieldDict) int {
	if f == nil {
		return 0
	}
	n := len(f.Widgets)
	for _, k := range f.Kids {
		n += countWidgets(k)
	}
	return n
}

// uniquePartial is a partial name for page p's copy that no field in the document
// already carries. The page number is the suffix because it is the one fact the
// operator can check against the paper: "name p2" is the box on page 2.
func uniquePartial(prefix, base string, page int, taken map[string]bool) string {
	suffix := " p" + strconv.Itoa(page)
	candidate := base + suffix
	for n := 2; taken[qualifiedName(prefix, candidate)]; n++ {
		candidate = base + suffix + "-" + strconv.Itoa(n)
	}
	taken[qualifiedName(prefix, candidate)] = true
	return candidate
}

// SplitSharedBytes is SplitSharedFields for a document held in memory.
//
// The bytes come back unchanged, and with no renames, when this reader cannot
// parse them or when there was nothing shared. Both are deliberate: the designer
// stores and serves what it is given, and a form whose dictionary is unusual
// enough to defeat the parse should be usable as a form, not refused. A failed
// split is a form with its original behaviour, which is the state of the world
// before this existed.
// The rewrite changes the bytes, and therefore the sha, which is the key the
// saved drawing is stored under. A document that had shared names AND a drawing
// saved against its old sha will not find that drawing on re-upload — it is a
// different document now, and that is the honest answer rather than a bug to
// paper over: serving the original bytes is what made the two boxes share a value
// in the first place.
func SplitSharedBytes(data []byte) ([]byte, []FieldRename, error) {
	doc, _, err := reader.ParsePDFReader(bytes.NewReader(data), reader.Options{})
	if err != nil {
		return data, nil, nil
	}
	doc.Catalog.Pages.Flatten()
	renames := SplitSharedFields(&doc, fieldPage(&doc))
	if len(renames) == 0 {
		// Not an optimisation. Re-writing a PDF changes its bytes, and here the
		// bytes are an identity: a designer that re-uploaded the same bond form
		// would otherwise get a new sha and lose the drawing saved against the
		// old one.
		return data, nil, nil
	}
	flattenInheritance(&doc)
	var out bytes.Buffer
	if err := doc.Write(&out, nil); err != nil {
		return nil, nil, fmt.Errorf("pdf: write split document: %w", err)
	}
	return out.Bytes(), renames, nil
}
