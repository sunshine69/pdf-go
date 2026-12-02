package pdf

import (
	"bytes"
	"fmt"

	"github.com/benoitkugler/pdf/model"
	"github.com/benoitkugler/pdf/reader"
)

// DrawnField is one box an operator drew, in the coordinates it is stored in.
type DrawnField struct {
	Name string
	Page int        // 1-based
	Rect [4]float64 // llx, lly, urx, ury in PDF points
	Text string     // the default value, drawn into the field
	// Sig makes the box a signature field (/FT/Sig) rather than a text field.
	// It is what a box drawn with the Signature tool is: an area to stamp a
	// signature into, with a name the signing pass can address it by.
	Sig bool
}

// Fielded writes a real AcroForm onto a document at the boxes an operator drew.
//
// This is what makes a drawing into a form. Until now this codebase has only
// ever filled fields a document already had; a tenancy agreement straight from a
// scan has none, so there was nothing to fill and the operator's boxes were
// pixels on a screen. Here the boxes become /Annots entries with a /Widget
// subtype and a text field each, which is what every viewer reads.
//
// An existing AcroForm is kept and extended rather than replaced. A document
// that already has fields may still need one more box — the signature the PDF
// forgot, the date line the drafter missed — and silently discarding the fields
// it shipped with would turn "add one field" into "delete the form".
//
// A field's /T name is set on the field, not the widget, because that is the
// inheritance rule: the widget is a rectangle, the field is the name and the
// value. Getting that backwards produces a document where the box is visible and
// the fill cannot find it.
func Fielded(data []byte, fields []DrawnField) ([]byte, error) {
	if len(fields) == 0 {
		// The caller drew nothing. Returning the bytes untouched is not an
		// optimisation: parsing and re-writing a PDF changes its bytes, and the
		// bytes are a hash here. A designer that saved an empty page would
		// otherwise hand back a different document than it was given, with the
		// same content and a different sha.
		return data, nil
	}
	doc, _, err := reader.ParsePDFReader(bytes.NewReader(data), reader.Options{})
	if err != nil {
		return nil, fmt.Errorf("pdf: parse for fielded: %w", err)
	}
	pages := doc.Catalog.Pages.Flatten()

	// A fresh AcroForm, or the document's own with its fields still in it.
	//
	// DA is the default appearance — the font and colour used to draw the text.
	// NeedAppearances tells the viewer to build the appearance stream itself
	// rather than expecting one to be embedded. Both are needed and for different
	// reasons: without DA the viewer has no font to draw with, and without
	// NeedAppearances it draws the rectangle and leaves it blank, because a
	// writer normally supplies a stream per widget and we deliberately do not —
	// generating one here would mean owning text layout, and every viewer does it
	// better than a server that has never seen the font.
	acro := doc.Catalog.AcroForm
	if acro.DA == "" {
		acro.DA = "/Helv 10 Tf 0 g"
	}
	// Asserted unconditionally from here: the empty request returned above, so
	// reaching this line means there is something new to draw. A document that
	// arrived with finished widgets has appearance streams its author laid out,
	// and asking the viewer to rebuild those is how a form comes back looking
	// subtly different from the one that was uploaded.
	acro.NeedAppearances = true

	names := make(map[string]bool, len(acro.Fields)+len(fields))
	for _, f := range acro.Fields {
		if f != nil {
			names[f.T] = true
		}
	}

	for _, d := range fields {
		if d.Name == "" {
			return nil, fmt.Errorf("pdf: drawn field has no name")
		}
		if names[d.Name] {
			return nil, fmt.Errorf("pdf: field %q already exists in this document", d.Name)
		}
		names[d.Name] = true
		if d.Page < 1 || d.Page > len(pages) {
			return nil, fmt.Errorf("pdf: field %q on page %d, document has %d page(s)",
				d.Name, d.Page, len(pages))
		}
		if !(d.Rect[2] > d.Rect[0]) || !(d.Rect[3] > d.Rect[1]) {
			return nil, fmt.Errorf("pdf: field %q has an empty rectangle %v", d.Name, d.Rect)
		}
		page := pages[d.Page-1]

		// A signature box is a field too, and it is the signing pass that puts
		// anything in it. Drawing it as a text field would give the operator a
		// box they can type into and the signature a corner of its own, which is
		// the bug this kind exists to fix: the stamp lands wherever the service
		// defaults to, page 1 for every document.
		if d.Sig {
			field := SignatureField(d.Name, page, d.Rect)
			acro.Fields = append(acro.Fields, field)
			continue
		}

		field := &model.FormFieldDict{
			FormFieldInheritable: model.FormFieldInheritable{
				FT: model.FormFieldText{V: d.Text},
				DA: "/Helv 10 Tf 0 g",
			},
		}
		field.T = d.Name

		widget := &model.AnnotationDict{
			Subtype: model.AnnotationWidget{},
			BaseAnnotation: model.BaseAnnotation{
				Rect: model.Rectangle{
					Llx: model.Fl(d.Rect[0]), Lly: model.Fl(d.Rect[1]),
					Urx: model.Fl(d.Rect[2]), Ury: model.Fl(d.Rect[3]),
				},
			},
		}
		field.Widgets = []model.FormFieldWidget{{AnnotationDict: widget}}
		page.Annots = append(page.Annots, widget)
		acro.Fields = append(acro.Fields, field)
	}
	doc.Catalog.AcroForm = acro

	// The document's own fields travel along with the drawn ones, and a widget
	// that was inheriting its name or type from a parent group loses both the
	// moment it is written as a merged annotation. See flattenInheritance.
	flattenInheritance(&doc)

	var out bytes.Buffer
	if err := doc.Write(&out, nil); err != nil {
		return nil, fmt.Errorf("pdf: write fielded: %w", err)
	}
	return out.Bytes(), nil
}
