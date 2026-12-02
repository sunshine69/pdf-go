package pdf

import (
	"fmt"
	"sort"
	"strings"

	"github.com/benoitkugler/pdf/model"
)

// SignatureBox is one area an operator drew for a signature, in PDF points with
// the origin at the page's bottom-left — the same convention a drawn text box
// uses, so the two kinds of box travel through the same table and the same
// coordinates.
type SignatureBox struct {
	Name string
	Page int        // 1-based
	Rect [4]float64 // llx, lly, urx, ury
}

// SignatureField builds the pair a signature area is made of: a field with
// /FT/Sig and the widget annotation that carries its rectangle.
//
// The three links have to agree — /FT/Sig on the field, /Subtype/Widget on the
// annotation, and the widget listed in the field's /Widgets so a writer can
// resolve /Parent — because pdfsign's appearance is drawn into the widget it
// finds by name. One of the three missing is a box a viewer displays and a
// signing pass cannot find, which is a signature in the wrong corner with no
// error to explain it.
//
// The widget is added to the page's /Annots when a page is given; a caller that
// attaches the annotation itself passes nil.
func SignatureField(name string, page *model.PageObject, rect [4]float64) *model.FormFieldDict {
	field := &model.FormFieldDict{
		FormFieldInheritable: model.FormFieldInheritable{FT: model.FormFieldSignature{}},
	}
	field.T = name
	widget := &model.AnnotationDict{
		Subtype: model.AnnotationWidget{},
		BaseAnnotation: model.BaseAnnotation{
			Rect: model.Rectangle{
				Llx: F(rect[0]), Lly: F(rect[1]), Urx: F(rect[2]), Ury: F(rect[3]),
			},
		},
	}
	field.Widgets = []model.FormFieldWidget{{AnnotationDict: widget}}
	if page != nil {
		page.Annots = append(page.Annots, widget)
	}
	return field
}

// AssignSignatureBoxes maps each party to one drawn signature area and answers
// where that party's signature should be stamped.
//
// Parties are matched in signing order against the boxes in reading order —
// page, then top of page down, then left to right, which is the order someone
// who drew them by eye expects. A box is used once: two signatures in one
// rectangle are one illegible stamp, and whichever was drawn second would
// overwrite the first inside the same byte range.
//
// A party whose name matches no box takes the next unused box in that reading
// order, since the designer's auto-names ("Signature 1", "Signature 2") match no
// party at all and every signature would otherwise fall back to the default
// column on page 1. Only a party left over after every box is used gets no
// placement. That fallback is what happened to every party before boxes could be
// drawn, and it stays the right answer for an envelope whose drafter never picked
// the Signature tool.
//
// The handle is the box's name, because that is the only thing a drafter can
// set: the parties are typed into the dispatch form after the boxes are drawn,
// so a box cannot carry a party id. A box named exactly the party matches, and
// so does one that begins with it — "Ann signature" for the party Ann. Several matches go to the shortest
// name, on the assumption that the barest one is the box that was meant.
func AssignSignatureBoxes(boxes []SignatureBox, parties []string, pageCount int) (map[string]SignaturePlacement, error) {
	if len(boxes) == 0 {
		return nil, nil
	}
	ordered := append([]SignatureBox(nil), boxes...)
	sort.SliceStable(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		if a.Page != b.Page {
			return a.Page < b.Page
		}
		if a.Rect[1] != b.Rect[1] {
			return a.Rect[1] > b.Rect[1]
		}
		return a.Rect[0] < b.Rect[0]
	})
	for _, b := range ordered {
		if b.Page < 1 {
			return nil, fmt.Errorf("pdf: signature box %q has page %d", b.Name, b.Page)
		}
		if pageCount > 0 && b.Page > pageCount {
			return nil, fmt.Errorf("pdf: signature box %q on page %d, document has %d page(s)",
				b.Name, b.Page, pageCount)
		}
		if !(b.Rect[2] > b.Rect[0]) || !(b.Rect[3] > b.Rect[1]) {
			return nil, fmt.Errorf("pdf: signature box %q has an empty rectangle %v", b.Name, b.Rect)
		}
	}

	out := make(map[string]SignaturePlacement, len(parties))
	usedBox := map[string]bool{}
	usedParty := map[string]bool{}
	for _, party := range parties {
		if party == "" || usedParty[party] {
			continue
		}
		b, ok := matchBox(ordered, party, usedBox)
		if !ok {
			continue
		}
		usedParty[party] = true
		usedBox[b.Name] = true
		out[party] = placementOf(b)
	}

	// Whatever a name did not claim is handed out in order: the next party takes
	// the next box, in the reading order the boxes were sorted into above.
	//
	// Without this the designer's own naming — "Signature 1", "Signature 2", from
	// the auto-fill — matches no party, and every signature falls back to the
	// default column. That is exactly the reported bug: boxes drawn, signatures
	// on page one. A drafter who names boxes deliberately still gets those names
	// honoured first, so a box called "Ann" on page 3 stays Ann's even when Ann is
	// the third party and the box was drawn last.
	next := 0
	for _, party := range parties {
		if party == "" || usedParty[party] {
			continue
		}
		for next < len(ordered) && usedBox[ordered[next].Name] {
			next++
		}
		if next >= len(ordered) {
			break
		}
		usedParty[party] = true
		usedBox[ordered[next].Name] = true
		out[party] = placementOf(ordered[next])
		next++
	}
	return out, nil
}

func placementOf(b SignatureBox) SignaturePlacement {
	return SignaturePlacement{
		Field: b.Name,
		Page:  b.Page,
		X:     b.Rect[0],
		Y:     b.Rect[1],
		W:     b.Rect[2] - b.Rect[0],
		H:     b.Rect[3] - b.Rect[1],
	}
}

// SignaturePlacement is where one party's signature goes. Field is the name of
// the drawn area, which is also what the signature field is called in the
// finished document — so a verifier can say which box carries which signature.
type SignaturePlacement struct {
	Field string
	Page  int
	X, Y  float64
	W, H  float64
}

// matchBox finds the box a party signs in. See AssignSignatureBoxes for the rule.
func matchBox(boxes []SignatureBox, party string, used map[string]bool) (SignatureBox, bool) {
	want := normaliseName(party)
	if want == "" {
		return SignatureBox{}, false
	}
	best := SignatureBox{}
	bestLen := -1
	for _, b := range boxes {
		if b.Name == "" || used[b.Name] {
			continue
		}
		got := normaliseName(b.Name)
		if got != want && !strings.HasPrefix(got, want+" ") && !strings.HasPrefix(got, want+"-") {
			continue
		}
		if bestLen < 0 || len(got) < bestLen {
			best, bestLen = b, len(got)
		}
	}
	if bestLen < 0 {
		return SignatureBox{}, false
	}
	return best, true
}

// normaliseName folds the differences that make two names look the same to a
// person and different to a string compare: case, and runs of whitespace.
func normaliseName(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}
