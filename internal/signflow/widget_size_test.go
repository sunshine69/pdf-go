package signflow

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/sunshine69/pdf-go/internal/pdf"
)

// The size of the signature box, from the request to the finished PDF.
//
// signpdf has always had W and H on its Widget, and PartyWidget has always
// defaulted them to 220x80. What was missing was the road: signflow.Widget only
// carried Field/Page/X/Y, so a size could not be sent at all, and the batch
// rebuilt the widget from the four stored columns with widgetOf(). Every
// signature this system has ever produced therefore measured 220x80 however its
// box was drawn — and a drafter who asked for a 600 point box and got 220 could
// not tell whether the request had been dropped or ignored, because the response
// looks the same either way.
//
// So the size is checked at each place it can be lost: the door (is a size that
// cannot render refused, rather than quietly stamping off the edge of the page),
// the request (does CreateRequest's size reach the row), and the finished
// document (is the stamp actually that wide). The row itself is covered by
// signstore's own widget tests.

// createWithSize is createWithWidget from widget_validate_test.go with a size in
// the widget, re-declared here so the two files stay independent.
func createWithSize(t *testing.T, w Widget) (*Deps, string, error) {
	t.Helper()
	ctx := context.Background()
	d := newDeps(t)
	in := sampleBytes(t)
	created, err := d.Create(ctx, CreateRequest{
		Template:  in,
		Fill:      fillSpecFor(t, in),
		Parties:   parties(1),
		Title:     "Sized",
		ExpiresIn: 48 * time.Hour,
		Widget:    w,
		Actor:     "api:test",
		LinkBase:  "http://127.0.0.1:8090",
	})
	if err != nil || created == nil {
		return d, "", err
	}
	return d, created.Envelope.ID, nil
}

// TestCreateStoresTheRequestedSize proves the size reaches the row. Until this
// build it could not: the type had nowhere to put it.
func TestCreateStoresTheRequestedSize(t *testing.T) {
	ctx := context.Background()
	d, id, err := createWithSize(t, Widget{Page: 1, Y: 100, W: 420.5, H: 120.25})
	if err != nil {
		t.Fatalf("create with a size: %v", err)
	}
	env, err := d.Store.GetEnvelope(ctx, id)
	if err != nil {
		t.Fatalf("read envelope back: %v", err)
	}
	if env.WidgetW != 420.5 || env.WidgetH != 120.25 {
		t.Errorf("the row holds %vx%v, want 420.5x120.25 — the size was dropped "+
			"between the request and the envelope", env.WidgetW, env.WidgetH)
	}

	// A request with no size still means "the service decides", which is what
	// every caller predating this field sends.
	d2, id2, err := createWithSize(t, Widget{Page: 1, Y: 100})
	if err != nil {
		t.Fatalf("create without a size: %v", err)
	}
	env2, err := d2.Store.GetEnvelope(ctx, id2)
	if err != nil {
		t.Fatalf("read the second envelope: %v", err)
	}
	if env2.WidgetW != 0 || env2.WidgetH != 0 {
		t.Errorf("a request with no size reads back %vx%v, want 0x0", env2.WidgetW, env2.WidgetH)
	}
}

// TestSignatureIsStampedAtTheRequestedSize is the claim that matters. A box
// stored at 397 points and stamped at 220 is a bug every other test in this file
// would still pass through.
//
// The measurement is the finished document's own field geometry — the numbers
// pdf.js will use to draw the page, and the numbers a reader sees.
func TestSignatureIsStampedAtTheRequestedSize(t *testing.T) {
	f := newBatchFixture(t, 1)
	ctx := context.Background()

	// Far from the 220x80 default, and not round either, so a measurement that
	// accidentally picked up the default cannot match it.
	const wantW = 397.0
	if _, err := f.deps.Store.DB().ExecContext(ctx,
		"update envelopes set widget_w = ?, widget_h = ? where id = ?",
		wantW, 113.0, f.env.ID); err != nil {
		t.Fatalf("set widget size: %v", err)
	}
	env, err := f.deps.Store.GetEnvelope(ctx, f.env.ID)
	if err != nil {
		t.Fatalf("read envelope: %v", err)
	}
	f.env = env

	f.consent(0, "Alice Adamson")
	out, err := f.runBatch()
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	data, err := f.deps.Store.GetPDF(out.Final)
	if err != nil {
		t.Fatalf("read final document: %v", err)
	}
	fields, err := pdf.FieldPages(data)
	if err != nil {
		t.Fatalf("read fields: %v", err)
	}

	var measured int
	for _, fld := range fields {
		if fld.Type != "signature" {
			continue
		}
		// The sample template declares two signature fields and only one gets a
		// drawn widget, and a field with no widget carries Rect [0 0 0 0] — legal
		// in PDF, and not a size anyone asked for. Measuring it would compare the
		// requested size against a hole in the page.
		if !hasArea(fld.Rect) {
			t.Logf("signature %q has rect %v (declared, not drawn); skipping", fld.Name, fld.Rect)
			continue
		}
		w := fld.Rect[2] - fld.Rect[0]
		h := fld.Rect[3] - fld.Rect[1]
		t.Logf("signature %q rect %v measures %.2f x %.2f", fld.Name, fld.Rect, w, h)
		// Width is the number to assert on. The batch stacks parties vertically,
		// which moves y and never x, and the crop can shorten the height, so a
		// height here is only checked for being a plausible box at all.
		if diff := w - wantW; diff > 0.5 || diff < -0.5 {
			t.Errorf("signature %q is %.2f points wide, want %.2f (off by %.2f): the size "+
				"stored on the envelope is not reaching the stamp", fld.Name, w, wantW, diff)
		}
		if h < 1 || h > 1000 {
			t.Errorf("signature %q is %.2f points tall, which is not a signature box", fld.Name, h)
		}
		measured++
	}
	if measured == 0 {
		t.Fatal("the signed document carries no signature fields; nothing was measured")
	}
}

// TestSignatureWithoutASizeKeepsTheDefault is the compatibility half: an envelope
// with no size — which is every envelope created before this build — must still
// come out at the size it always was, so this change cannot silently restamp
// existing documents at some new dimension.
func TestSignatureWithoutASizeKeepsTheDefault(t *testing.T) {
	f := newBatchFixture(t, 1)
	f.consent(0, "Alice Adamson")
	out, err := f.runBatch()
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	data, err := f.deps.Store.GetPDF(out.Final)
	if err != nil {
		t.Fatalf("read final document: %v", err)
	}
	fields, err := pdf.FieldPages(data)
	if err != nil {
		t.Fatalf("read fields: %v", err)
	}
	var seen int
	for _, fld := range fields {
		if fld.Type != "signature" {
			continue
		}
		if !hasArea(fld.Rect) {
			continue // declared but not drawn; there is no size to check
		}
		w := fld.Rect[2] - fld.Rect[0]
		seen++
		if diff := w - 220.0; diff > 0.5 || diff < -0.5 {
			t.Errorf("an envelope with no stored size signed %.2f points wide, want the "+
				"longstanding default of 220: %v", w, fld.Name)
		}
	}
	if seen == 0 {
		t.Fatal("the signed document carries no signature fields; nothing was measured")
	}
}

// TestCreateRefusesUnrenderableSizes keeps the door shut. A box too big for the
// paper does not fail: the rect is written as asked and the stamp lands off the
// edge, so a 5000 point box produces a signed document with no signature
// visible on it, which is the worst kind of success.
func TestCreateRefusesUnrenderableSizes(t *testing.T) {
	cases := []struct {
		name     string
		w        Widget
		want     string
		wantHint string
	}{
		{"width off any page", Widget{Page: 1, Y: 100, W: 5000, H: 80}, "widget.w", "0 means"},
		{"height off any page", Widget{Page: 1, Y: 100, W: 220, H: 4000}, "widget.h", "0 means"},
		{"negative width", Widget{Page: 1, Y: 100, W: -10}, "widget.w", "negative"},
		{"negative height", Widget{Page: 1, Y: 100, H: -1}, "widget.h", "negative"},
		{"not a number", Widget{Page: 1, Y: 100, W: math.NaN()}, "widget.w", "points"},
		{"infinite height", Widget{Page: 1, Y: 100, H: math.Inf(1)}, "widget.h", "points"},
		// The one the guard existed to catch: a size on its own, with no page or
		// coordinate named, used to fall into the "nothing was asked for" branch
		// and be accepted unread.
		{"a size with no placement", Widget{W: 9999}, "widget.w", "0 means"},
	}
	for _, tc := range cases {
		err := createWithWidget(t, tc.w)
		if err == nil {
			t.Errorf("%s: create accepted %+v, want it refused", tc.name, tc.w)
			continue
		}
		var ve *ErrValidation
		if !AsValidation(err, &ve) {
			t.Errorf("%s: got %v, want a validation error", tc.name, err)
			continue
		}
		if ve.Field != tc.want {
			t.Errorf("%s: blamed %q, want %q (message %q)", tc.name, ve.Field, tc.want, ve.Msg)
		}
		// Only the too-large hint needs to offer the way out. The others are
		// cases where 0 was already legal and the caller simply sent something
		// that is not a size, so naming the range is enough; appending "or send 0"
		// to a negative-number message would tell the caller nothing about what
		// they got wrong.
		if tc.wantHint != "" && !strings.Contains(ve.Hint, tc.wantHint) {
			t.Errorf("%s: hint %q does not mention %q", tc.name, ve.Hint, tc.wantHint)
		}
	}
}

// TestCreateAcceptsZeroAndSaneSizes is the other half of the door: zero must stay
// legal, because every request predating this field sends it, and the default
// box must not be refused as too small.
func TestCreateAcceptsZeroAndSaneSizes(t *testing.T) {
	n, err := pdf.PageCount(sampleBytes(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []Widget{
		{},                                // nothing asked for at all
		{Page: 1, Y: 100},                 // placement, no size
		{Page: 1, Y: 100, W: 0, H: 0},     // explicitly no size
		{Page: 1, Y: 100, W: 220, H: 80},  // the default, spelled out
		{Page: 1, Y: 100, W: 792, H: 100}, // as wide as letter landscape
		{Page: n, Y: 100, W: 100, H: 40},  // small, last page
	} {
		if err := createWithWidget(t, w); err != nil {
			t.Errorf("create refused %+v: %v", w, err)
		}
	}
}

// hasArea reports whether a rect has four numbers and nonzero extent. A
// signature field declared without a drawn widget carries [0 0 0 0], which is
// legal PDF and is not a size anybody asked for, so it must not be measured
// against a requested one.
func hasArea(r []float64) bool {
	return len(r) >= 4 && (r[2] != r[0] || r[3] != r[1])
}
