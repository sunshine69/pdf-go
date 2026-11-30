package signstore

import (
	"context"
	"errors"
	"math"
	"testing"
)

// The drawn boxes have to survive a save, a reload, and a failed save.
//
// The last one is the point of this file. A layout is hours of placement on a
// twenty-page agreement, and the save is a whole-set replace, so the delete that
// clears the old set runs in the same transaction as the inserts that write the
// new one. If a bad box were discovered *after* the delete — a duplicated name
// caught by the UNIQUE index, say — the transaction would roll back and the
// operator would be left with an empty page and no explanation. Validating
// before opening the transaction is what prevents that, and the third case below
// is the only thing that proves it happened.

func newLayoutStore(t *testing.T) *Store {
	t.Helper()
	db, err := Open(context.Background(), t.TempDir()+"/signsrv.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := Migrate(context.Background(), db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return NewStore(db, t.TempDir())
}

func TestLayoutRoundTripsInDrawOrder(t *testing.T) {
	ctx := context.Background()
	s := newLayoutStore(t)

	// Deliberately not in name order and not in page order: the middle box was
	// drawn first, so it has to come back first.
	set := []Layout{
		{Kind: "text", Name: "Text Field 2", Page: 3, X: 250, Y: 600, W: 120, H: 24},
		{Kind: "text", Name: "Text Field 1", Page: 1, X: 60, Y: 700, W: 200, H: 24,
			Required: true, DefaultValue: "Kaykraft Pty Ltd"},
		{Kind: "text", Name: "Lessor address", Page: 1, X: 60, Y: 640, W: 400, H: 48},
	}
	if err := s.ReplaceLayout(ctx, "sha-aaa", "admin@local", set, 0); err != nil {
		t.Fatalf("replace: %v", err)
	}

	got, err := s.GetLayout(ctx, "sha-aaa")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if len(got) != len(set) {
		t.Fatalf("read back %d boxes, want %d", len(got), len(set))
	}
	for i, want := range set {
		if got[i].Name != want.Name || got[i].Page != want.Page {
			t.Errorf("box %d is %q on page %d, want %q on page %d",
				i, got[i].Name, got[i].Page, want.Name, want.Page)
		}
		if got[i].X != want.X || got[i].Y != want.Y || got[i].W != want.W || got[i].H != want.H {
			t.Errorf("box %d rect is {%g %g %g %g}, want {%g %g %g %g}",
				i, got[i].X, got[i].Y, got[i].W, got[i].H, want.X, want.Y, want.W, want.H)
		}
	}
	// The two fields that carry something other than a rect: a required flag and
	// a default. Both are booleans/strings crossing a sqlite column, which is
	// where a 0/1 or an empty-string-vs-NULL mistake shows up.
	if !got[1].Required {
		t.Error(`"Text Field 1" came back not required`)
	}
	if got[1].DefaultValue != "Kaykraft Pty Ltd" {
		t.Errorf("default_value is %q, want the company name", got[1].DefaultValue)
	}
	if got[0].Required {
		t.Error(`"Text Field 2" came back required, but was not`)
	}

	// A second save replaces rather than adds, and the page the operator cleared
	// reads back as empty rather than as the old drawing.
	if err := s.ReplaceLayout(ctx, "sha-aaa", "admin@local", nil, 0); err != nil {
		t.Fatalf("replace to empty: %v", err)
	}
	if got, err := s.GetLayout(ctx, "sha-aaa"); err != nil || len(got) != 0 {
		t.Errorf("after clearing, got %d boxes and err %v, want 0 and nil", len(got), err)
	}
}

func TestLayoutIsPerDocument(t *testing.T) {
	ctx := context.Background()
	s := newLayoutStore(t)

	if err := s.ReplaceLayout(ctx, "sha-aaa", "", []Layout{
		{Kind: "text", Name: "Text Field 1", Page: 1, X: 10, Y: 10, W: 50, H: 20},
	}, 0); err != nil {
		t.Fatalf("replace aaa: %v", err)
	}
	// The same name on a different document. The UNIQUE index is per document on
	// purpose: two templates both start with a box called "Text Field 1", and
	// refusing the second one would make the designer unusable after the first.
	if err := s.ReplaceLayout(ctx, "sha-bbb", "", []Layout{
		{Kind: "text", Name: "Text Field 1", Page: 2, X: 10, Y: 10, W: 50, H: 20},
	}, 0); err != nil {
		t.Fatalf("replace bbb: %v", err)
	}
	for _, sha := range []string{"sha-aaa", "sha-bbb"} {
		got, err := s.GetLayout(ctx, sha)
		if err != nil || len(got) != 1 {
			t.Errorf("%s: got %d boxes, err %v, want 1 and nil", sha, len(got), err)
		}
	}
	// A document nobody has drawn on reads empty, not missing.
	if got, err := s.GetLayout(ctx, "sha-never"); err != nil || len(got) != 0 {
		t.Errorf("unknown sha: got %d boxes, err %v, want 0 and nil", len(got), err)
	}
}

func TestBadLayoutLeavesThePreviousDrawingAlone(t *testing.T) {
	ctx := context.Background()
	s := newLayoutStore(t)

	good := []Layout{
		{Kind: "text", Name: "Text Field 1", Page: 1, X: 10, Y: 10, W: 50, H: 20},
		{Kind: "text", Name: "Text Field 2", Page: 1, X: 10, Y: 40, W: 50, H: 20},
	}
	if err := s.ReplaceLayout(ctx, "sha-aaa", "", good, 0); err != nil {
		t.Fatalf("replace: %v", err)
	}

	// Three ways this save is bad, and each has to leave the two good boxes
	// exactly where they were.
	bad := map[string][]Layout{
		"duplicate name": {
			{Kind: "text", Name: "Same", Page: 1, X: 0, Y: 0, W: 10, H: 10},
			{Kind: "text", Name: "Same", Page: 1, X: 0, Y: 30, W: 10, H: 10},
		},
		"zero height": {
			{Kind: "text", Name: "Flat", Page: 1, X: 0, Y: 0, W: 100, H: 0},
		},
		"kind we cannot draw": {
			{Kind: "checkbox", Name: "Tick", Page: 1, X: 0, Y: 0, W: 12, H: 12},
		},
		"page zero": {
			{Kind: "text", Name: "NoPage", Page: 0, X: 0, Y: 0, W: 10, H: 10},
		},
	}
	for name, set := range bad {
		if err := s.ReplaceLayout(ctx, "sha-aaa", "", set, 0); err == nil {
			t.Errorf("%s: accepted a box it should refuse", name)
		}
		got, err := s.GetLayout(ctx, "sha-aaa")
		if err != nil {
			t.Fatalf("%s: get: %v", name, err)
		}
		if len(got) != 2 || got[0].Name != "Text Field 1" || got[1].Name != "Text Field 2" {
			t.Errorf("%s: a refused save changed the drawing: %d boxes, %v", name, len(got), got)
		}
	}

	// NaN is the one that cannot be written by the designer, and the one a JSON
	// body can send. A box with NaN coordinates draws nowhere on every page.
	if err := s.ReplaceLayout(ctx, "sha-aaa", "", []Layout{
		{Kind: "text", Name: "NaN", Page: 1, X: math.NaN(), Y: 0, W: 10, H: 10},
	}, 0); err == nil {
		t.Error("accepted a box at NaN x")
	}

	// The duplicate has to be identifiable without matching on a driver's error
	// text, because the API answers 400 naming the field.
	err := s.ReplaceLayout(ctx, "sha-aaa", "", bad["duplicate name"], 0)
	if !errors.Is(err, ErrDuplicateLayoutName) {
		t.Errorf("duplicate name returned %v, which is not ErrDuplicateLayoutName", err)
	}
}

func TestLayoutPageCannotExceedTheDocument(t *testing.T) {
	ctx := context.Background()
	s := newLayoutStore(t)

	// maxPage comes from the upload response, which already counted the pages.
	// Dragging on a thumbnail that does not exist is possible: the client holds
	// the drawing and the server holds the count, and only the server can compare.
	if err := s.ReplaceLayout(ctx, "sha-aaa", "", []Layout{
		{Kind: "text", Name: "OffTheEnd", Page: 9, X: 10, Y: 10, W: 50, H: 20},
	}, 3); err == nil {
		t.Error("accepted page 9 of a 3 page document")
	}
	if err := s.ReplaceLayout(ctx, "sha-aaa", "", []Layout{
		{Kind: "text", Name: "LastPage", Page: 3, X: 10, Y: 10, W: 50, H: 20},
	}, 3); err != nil {
		t.Errorf("refused page 3 of a 3 page document: %v", err)
	}
}
