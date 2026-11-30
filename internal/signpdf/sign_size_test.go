package signpdf

import (
	"context"
	"testing"
	"time"
)

// What the signature actually came out the size of.
//
// placement() fits a box to the page. A caller that asked for 400x200 on a page
// that can only hold 300x200 cannot tell from the signed bytes alone — the rect
// in the document is already the shrunk one, and there is no record of the
// request. Out.Widget carries the box that was drawn, so the difference can be
// reported rather than silently accepted.
//
// This matters because the size feature first shipped with the requested size
// arriving at the API, being stored, and then being ignored on the way to the
// stamp: every signature came out 220x80 no matter what was asked. A caller
// comparing what it sent against what Out.Widget reports catches that class of
// bug; comparing against nothing catches none of it.

func signAt(t *testing.T, tsa *testTSA, w Widget) *Out {
	t.Helper()
	s := newTestService(t, tsa)
	certified, err := s.Certify(context.Background(), testPDF(t), certifyOpts(tsa, "signsrv"))
	if err != nil {
		t.Fatalf("certify: %v", err)
	}
	out, err := s.SignParty(context.Background(), certified.Data, PartyOptions{
		Name: "Steve Kieu", Email: "steve@example.test", Reason: "I agree",
		Signature: "agreed", Widget: w, TSAURL: tsa.URL, Now: time.Now(),
	})
	if err != nil {
		t.Fatalf("SignParty at %v: %v", w, err)
	}
	return out
}

// fittedSize runs placement() on the signed document, which is the computation
// that produced the rect: Out.Widget has to agree with it, because a rect sized
// one way and an appearance stream sized another is a viewer stretching one to
// match the other.
//
// Measuring the rect out of the bytes instead would be the stronger check, and
// it is what the signflow package does — but our own reader cannot re-parse a
// single-party PAdES increment ("duplicate key" on the signed objects), which
// is why acceptance-6 in sign_test.go asserts through placement() too.
func fittedSize(t *testing.T, data []byte, w Widget) (float64, float64) {
	t.Helper()
	doc, err := openForTest(data)
	if err != nil {
		t.Fatalf("open for placement: %v", err)
	}
	_, _, fitted, err := placement(doc, w)
	if err != nil {
		t.Fatalf("placement: %v", err)
	}
	return fitted.W, fitted.H
}

func TestOutReportsTheBoxThatWasDrawn(t *testing.T) {
	tsa := newTSA(t)

	// A box that fits the page is drawn as asked and reported as asked. If this
	// ever shrinks, every signature changes size without anybody deciding.
	asked := Widget{Page: 1, X: 60, Y: 60, W: 240, H: 90}
	out := signAt(t, tsa, asked)
	if out.Widget.W != asked.W || out.Widget.H != asked.H {
		t.Errorf("asked for %gx%g and reported %gx%g; a box that fits should be drawn as asked",
			asked.W, asked.H, out.Widget.W, out.Widget.H)
	}
	if out.Widget.Page != 1 {
		t.Errorf("reported page %d, want the page the signature is on", out.Widget.Page)
	}
	fw, fh := fittedSize(t, out.Data, asked)
	if fw != out.Widget.W || fh != out.Widget.H {
		t.Errorf("placement fitted the box to %gx%g but Out reports %gx%g; the rect and the appearance stream would disagree",
			fw, fh, out.Widget.W, out.Widget.H)
	}
}

func TestOutReportsABoxShrunkToFitThePage(t *testing.T) {
	tsa := newTSA(t)

	// A box far larger than the page cannot be drawn as asked. It is shrunk so
	// the signature prints rather than failing the batch, and what makes that
	// defensible is that the shrunk size is what comes back. Reporting the
	// requested size here would tell the caller there was no resize when there
	// was one — the silent-ignoring bug in a new costume.
	asked := Widget{Page: 1, X: 60, Y: 60, W: 100_000, H: 100_000}
	out := signAt(t, tsa, asked)
	if out.Widget.W >= asked.W || out.Widget.H >= asked.H {
		t.Fatalf("reported %gx%g, not smaller than the %gx%g requested; "+
			"a box that had to shrink must report the size it shrank to",
			out.Widget.W, out.Widget.H, asked.W, asked.H)
	}

	od, err := openForTest(out.Data)
	if err != nil {
		t.Fatalf("open for crop box: %v", err)
	}
	box, err := cropBox(od, 1)
	if err != nil {
		t.Fatalf("crop box: %v", err)
	}
	if out.Widget.W > box[2]-box[0] || out.Widget.H > box[3]-box[1] {
		t.Errorf("reported box %gx%g does not fit the page crop box %v",
			out.Widget.W, out.Widget.H, box)
	}
	if out.Widget.H < minAppearanceHeight {
		t.Errorf("shrunk to %gx%g, which is not a legible signature", out.Widget.W, out.Widget.H)
	}
	fw, fh := fittedSize(t, out.Data, asked)
	if fw != out.Widget.W || fh != out.Widget.H {
		t.Errorf("placement fitted the shrunk box to %gx%g but Out reports %gx%g",
			fw, fh, out.Widget.W, out.Widget.H)
	}
}

func TestOutReportsTheDefaultWhenNoSizeWasAsked(t *testing.T) {
	tsa := newTSA(t)

	// Every request that predates the size feature sends no size at all. Those
	// callers must not be told their box was resized, which means the reported
	// box has to be the default rather than zero.
	out := signAt(t, tsa, Widget{Page: 1, X: 60, Y: 60})
	if out.Widget.W != AppearanceWidth || out.Widget.H != AppearanceHeight {
		t.Errorf("a request naming no size was drawn %gx%g, want the %vx%v default",
			out.Widget.W, out.Widget.H, AppearanceWidth, AppearanceHeight)
	}
}
