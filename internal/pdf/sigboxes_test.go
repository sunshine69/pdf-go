package pdf

import (
	"strings"
	"testing"
)

// Which party signs in which drawn box.
//
// The bug this covers is the one an operator sees: boxes drawn on page 3, the
// signature stamped on page 1. Nothing in the pipeline was broken — the batch
// simply had one placement for the whole envelope and stacked every party down
// it. These tests hold the matching rule that replaces that, because the rule is
// where a signature either finds its box or does not.

func sigBox(name string, page int, x, y, w, h float64) SignatureBox {
	return SignatureBox{Name: name, Page: page, Rect: [4]float64{x, y, x + w, y + h}}
}

func TestAssignSignatureBoxesMatchesABoxNamedForTheParty(t *testing.T) {
	boxes := []SignatureBox{
		sigBox("Signature 1", 1, 72, 700, 180, 60),
		sigBox("Berta signature", 3, 72, 620, 180, 60),
	}
	got, err := AssignSignatureBoxes(boxes, []string{"Ann Adamson", "berta brandt"}, 4)
	if err != nil {
		t.Fatalf("assign: %v", err)
	}
	pl, ok := got["berta brandt"]
	if !ok {
		t.Fatal("the box named for Berta was not matched to her")
	}
	if pl.Page != 3 {
		t.Fatalf("Berta signs on page %d, want 3", pl.Page)
	}
	if pl.Field != "Berta signature" {
		t.Fatalf("Berta's placement names field %q, want %q", pl.Field, "Berta signature")
	}
	if pl.W != 180 || pl.H != 60 {
		t.Fatalf("Berta's box is %gx%g, want 180x60 — the stamp must fill the drawn area", pl.W, pl.H)
	}
	// Ann is named nowhere, and one box is left over, so the positional pass
	// gives her the unused one. A party only falls back to the default column
	// once every box has been claimed.
	if pl, ok := got["Ann Adamson"]; !ok || pl.Field != "Signature 1" {
		t.Fatalf("Ann got %v, want the unused box %q", pl, "Signature 1")
	}
}

func TestAssignSignatureBoxesGivesEachPartyItsOwnBox(t *testing.T) {
	// The designer's auto-names match no party. Left at that, every signature
	// fell back to the default column on page 1 — the reported bug.
	boxes := []SignatureBox{
		sigBox("Signature 1", 2, 72, 700, 180, 60),
		sigBox("Signature 2", 2, 72, 500, 180, 60),
		sigBox("Signature 3", 4, 72, 640, 180, 60),
	}
	got, err := AssignSignatureBoxes(boxes, []string{"Ann", "Bert", "Ces"}, 4)
	if err != nil {
		t.Fatalf("assign: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("only %d of 3 parties got a box", len(got))
	}
	seen := map[string]bool{}
	for party, pl := range got {
		if seen[pl.Field] {
			t.Fatalf("%s and another party both got %s; two signatures in one rectangle are one illegible stamp",
				party, pl.Field)
		}
		seen[pl.Field] = true
		if pl.Page < 1 {
			t.Fatalf("%s has page %d", party, pl.Page)
		}
	}
	if got["Ann"].Page != 2 || got["Bert"].Page != 2 || got["Ces"].Page != 4 {
		t.Fatalf("reading order broken: Ann p%d, Bert p%d, Ces p%d — want p2, p2 (top first), p4",
			got["Ann"].Page, got["Bert"].Page, got["Ces"].Page)
	}
	// Reading order is top of the page downwards, so the box drawn higher up is
	// the first party's.
	if got["Ann"].Y <= got["Bert"].Y {
		t.Fatalf("Ann got y=%v and Bert y=%v; the box nearer the top of the page goes first",
			got["Ann"].Y, got["Bert"].Y)
	}
}

func TestAssignSignatureBoxesStopsWhenTheBoxesRunOut(t *testing.T) {
	boxes := []SignatureBox{sigBox("Signature 1", 2, 72, 700, 180, 60)}
	got, err := AssignSignatureBoxes(boxes, []string{"Ann", "Bert"}, 4)
	if err != nil {
		t.Fatalf("assign: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("%d parties placed, want 1 — the second party must fall back to the envelope's widget", len(got))
	}
	if _, ok := got["Bert"]; ok {
		t.Fatal("Bert was placed in a box that is already Ann's")
	}
}

func TestAssignSignatureBoxesRefusesABoxOnAMissingPage(t *testing.T) {
	boxes := []SignatureBox{sigBox("Signature 1", 9, 72, 700, 180, 60)}
	if _, err := AssignSignatureBoxes(boxes, []string{"Ann"}, 4); err == nil {
		t.Fatal("a box on page 9 of a 4 page document was accepted; this is the mistake that " +
			"would otherwise surface as a signature the batch refuses hours later")
	} else if !strings.Contains(err.Error(), "page 9") {
		t.Fatalf("error does not name the page: %v", err)
	}
}

func TestAssignSignatureBoxesRefusesAnEmptyRectangle(t *testing.T) {
	boxes := []SignatureBox{sigBox("Signature 1", 1, 72, 700, 0, 60)}
	if _, err := AssignSignatureBoxes(boxes, []string{"Ann"}, 4); err == nil {
		t.Fatal("a zero-width box was accepted")
	}
}

func TestSignatureFieldIsWrittenAsASigField(t *testing.T) {
	// pdfsign finds the widget by name and draws the appearance into it. The
	// three links have to agree or the box displays and the signature lands
	// elsewhere with no error to say so.
	data := fieldlessFrom(t, "../../testdata/sample4.pdf")
	fielded, err := Fielded(data, []DrawnField{
		{Name: "Ann signature", Page: 1, Rect: [4]float64{72, 640, 252, 700}, Sig: true},
	})
	if err != nil {
		t.Fatalf("fielded: %v", err)
	}
	targets, err := FieldPages(fielded)
	if err != nil {
		t.Fatalf("read fields back: %v", err)
	}
	tgt, _, ok := LookupTarget(targets, "Ann signature")
	if !ok {
		t.Fatalf("the drawn signature box is not a field of the document; fields are %v", FieldNames(targets))
	}
	if tgt.Type != "signature" {
		t.Fatalf("the box is type %q, want signature — a text field there is a box someone can type into", tgt.Type)
	}
	if !tgt.HasWidget {
		t.Fatal("the signature field has no widget annotation, so a signing pass cannot find the box")
	}
	if len(tgt.Rect) != 4 || tgt.Rect[0] != 72 || tgt.Rect[2] != 252 {
		t.Fatalf("widget rect is %v, want the rectangle that was drawn", tgt.Rect)
	}
	if tgt.Page != 1 {
		t.Fatalf("the box is on page %d, want 1", tgt.Page)
	}
}

func TestFieldedKeepsTextAndSignatureBoxesApart(t *testing.T) {
	data := fieldlessFrom(t, "../../testdata/sample4.pdf")
	fielded, err := Fielded(data, []DrawnField{
		{Name: "Site notes", Page: 1, Rect: [4]float64{72, 660, 292, 682}, Text: "inspection Tuesday"},
		{Name: "Ann signature", Page: 1, Rect: [4]float64{72, 560, 252, 620}, Sig: true},
	})
	if err != nil {
		t.Fatalf("fielded: %v", err)
	}
	targets, err := FieldPages(fielded)
	if err != nil {
		t.Fatalf("read fields back: %v", err)
	}
	if got := targets["Site notes"].Type; got != "text" {
		t.Fatalf("the text box is type %q, want text", got)
	}
	if got := targets["Ann signature"].Type; got != "signature" {
		t.Fatalf("the signature box is type %q, want signature", got)
	}
}
