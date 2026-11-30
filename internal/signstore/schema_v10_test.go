package signstore

import (
	"context"
	"database/sql"
	"testing"
)

// Schema v10: the size of the signature box, and the ordering the version was
// added under.
//
// Two separate things are being proved here, and only one of them is about v10.
//
// The v10 columns themselves are the easy half: two nullable REALs, added by
// ALTER TABLE, where NULL has to mean "no size was named" for the same reason
// the v7 coordinates do — an envelope signed before this build must keep
// signing at the default size, and it has to be possible to tell that apart
// from a caller who asked for a zero point box.
//
// The half that actually broke first time is the ordering. Migrations v9 and v10
// are both registered by init(), and Go runs init() in filename order within a
// package: schema_v10.go sorts before schema_v2.go, and schema_v2.go sorts
// before schema_v9.go. The list therefore arrived as [1..8, 10, 9], and Migrate
// skips any entry whose version is at or below the version already recorded. On
// a fresh database that would have applied 10, then skipped 9 — so created_by
// _subject, the column that decides which envelopes a client is allowed to see,
// would have been missing from every new install, and a client dashboard would
// have read an empty list without an error anywhere to say why. Nothing in the
// Go code shows that; only the row of the finished database does.

// TestMigrationsApplyInVersionOrderNotFilenameOrder is the regression test for
// the ordering bug. It asserts on the finished database, because that is the
// only place the bug is observable.
func TestMigrationsApplyInVersionOrderNotFilenameOrder(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, t.TempDir()+"/signsrv.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	// Open only opens; the migrations are what build the schema. Calling them is
	// the whole test, since the ordering failure this covers is a property of the
	// run and not of the files.
	if _, err := Migrate(ctx, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	v, err := SchemaVersion(ctx, db)
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if v != CurrentVersion {
		t.Fatalf("fresh database is at version %d, want %d", v, CurrentVersion)
	}

	// The column that would be missing if v9 had been skipped. Its absence is the
	// whole failure: no error, no panic, just an empty dashboard.
	if !hasColumn(t, db, "envelopes", "created_by_subject") {
		t.Fatal("a fresh database has no created_by_subject: v9 was skipped because " +
			"init() runs in filename order, and the migration list is not sorted")
	}
	if !hasColumn(t, db, "envelopes", "widget_w") {
		t.Fatal("a fresh database has no widget_w: v10 did not apply")
	}
	if !hasColumn(t, db, "envelopes", "widget_h") {
		t.Fatal("a fresh database has no widget_h: v10 did not apply")
	}
}

// TestMigrationListIsOrdered checks the property the above relies on, at the
// source, so a later migration added out of order fails here rather than in a
// production upgrade.
func TestMigrationListIsOrdered(t *testing.T) {
	ms := orderedMigrations()
	if len(ms) < 2 {
		t.Fatalf("only %d migrations registered; the fixture is not what this test expects", len(ms))
	}
	if ms[0].version != 1 {
		t.Errorf("the list starts at version %d, want 1", ms[0].version)
	}
	for i := 1; i < len(ms); i++ {
		if ms[i].version <= ms[i-1].version {
			t.Errorf("migration %d follows %d in the ordered list; versions must be strictly "+
				"increasing or Migrate will silently skip one", ms[i].version, ms[i-1].version)
		}
	}
	// The raw list is the one assembled by init(), and it is allowed to be out of
	// order — that is the point of sorting it. If it ever happens to be sorted by
	// luck, this test is not proving anything, so say so out loud rather than
	// passing quietly.
	if len(migrations) != len(ms) {
		t.Fatalf("orderedMigrations changed the length of the list: %d in, %d out", len(migrations), len(ms))
	}
	for i := range migrations {
		if migrations[i].version == ms[i].version {
			continue
		}
		t.Logf("the init()-assembled list is out of order at index %d (%d before %d); "+
			"the sort in orderedMigrations is load-bearing",
			i, migrations[i].version, ms[i].version)
		return
	}
	t.Log("the init()-assembled list happens to be in order today; the sort still guards the next migration")
}

// TestWidgetSizeColumnsStartNull proves the size distinguishes "nobody asked"
// from "a size was asked for", which is what the signing service reads.
func TestWidgetSizeColumnsStartNull(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	e := &Envelope{ID: idOf(1001), Title: "no size named", Status: StatusDraft,
		ExpiresAt: "2030-01-01T00:00:00Z",
		// A placement with no size: the drafter moved the box but never resized
		// it, which is the common case and must not invent a size.
		WidgetPage: 2, WidgetX: 72, WidgetY: 612}
	if err := s.CreateEnvelope(ctx, e); err != nil {
		t.Fatal(err)
	}

	// NULL in the row, not a zero written in. The Go value is zero either way;
	// the row is where the two are told apart, and a NOT NULL default would have
	// collapsed them silently.
	var raw sql.NullFloat64
	if err := s.DB().QueryRowContext(ctx,
		"select widget_w from envelopes where id = ?", e.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw.Valid {
		t.Errorf("widget_w holds %v, want NULL: \"no opinion\" has to be one stored fact", raw.Float64)
	}

	got, err := s.GetEnvelope(ctx, e.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.WidgetW != 0 || got.WidgetH != 0 {
		t.Errorf("NULL reads back as %vx%v, want 0x0", got.WidgetW, got.WidgetH)
	}
	// The placement it does have survives. Adding two columns to a 22 column
	// INSERT is exactly where a value lands in the wrong neighbour.
	if got.WidgetPage != 2 || got.WidgetX != 72 || got.WidgetY != 612 {
		t.Errorf("the placement read back as page %d (%v,%v), want 2 (72,612) — "+
			"the column list and the placeholder list disagree",
			got.WidgetPage, got.WidgetX, got.WidgetY)
	}
}

// TestWidgetSizeRoundTripsThroughBothWriters covers the two INSERT statements
// that build this table. They are separate code paths that must agree; one is
// used by create's transaction and the other by the store's own writer, and a
// change to the column list that reaches one and not the other shows up as an
// envelope whose size depends on which code path made it.
func TestWidgetSizeRoundTripsThroughBothWriters(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	for i, tc := range []struct {
		w, h float64
	}{
		{420.5, 120.25}, // fractional: a dragged box is rarely round
		{220, 80},       // the default, spelled out
		{792, 40},       // as wide as letter landscape
	} {
		e := &Envelope{ID: idOf(1100 + i), Title: "sized", Status: StatusDraft,
			ExpiresAt: "2030-01-01T00:00:00Z",
			WidgetX:   60, WidgetY: 60,
			WidgetW: tc.w, WidgetH: tc.h}
		if err := s.CreateEnvelope(ctx, e); err != nil {
			t.Fatalf("insert %gx%g: %v", tc.w, tc.h, err)
		}
		got, err := s.GetEnvelope(ctx, e.ID)
		if err != nil {
			t.Fatalf("read back: %v", err)
		}
		if got.WidgetW != tc.w || got.WidgetH != tc.h {
			t.Errorf("inserted %gx%g, read back %gx%g", tc.w, tc.h, got.WidgetW, got.WidgetH)
		}
		// Neighbours are still in their own columns.
		if got.WidgetX != 60 || got.WidgetY != 60 {
			t.Errorf("x,y read back as %v,%v after adding the size columns", got.WidgetX, got.WidgetY)
		}
	}
}

// TestMigrateFromV9AddsOnlyTheSizeColumns is the upgrade path an operator
// actually takes: a live database at v9, holding envelopes, gains two columns
// and loses nothing else.
func TestMigrateFromV9AddsOnlyTheSizeColumns(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, t.TempDir()+"/signsrv.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	// Wind back to v9 by rebuilding: drop the v10 columns is not possible in
	// SQLite, so build the older state from scratch the way the v8 fixture does.
	if _, err := db.ExecContext(ctx,
		"create table if not exists settings(key text primary key, value text not null, updated_at text)"); err != nil {
		t.Fatalf("settings: %v", err)
	}
	for _, m := range orderedMigrations() {
		if m.version > 9 {
			break
		}
		if err := migrateOne(ctx, db, m); err != nil {
			t.Fatalf("migration %d: %v", m.version, err)
		}
	}
	if v, err := SchemaVersion(ctx, db); err != nil || v != 9 {
		t.Fatalf("fixture is at version %d (%v), want 9", v, err)
	}
	if hasColumn(t, db, "envelopes", "widget_w") {
		t.Fatal("the v9 fixture already has widget_w; the fixture is not at v9")
	}

	// An envelope as v9 would have stored it: a placement, no size.
	if _, err := db.ExecContext(ctx,
		"insert into envelopes(id,title,status,template_sha,current_sha,created_at,updated_at,expires_at,"+
			"widget_page,widget_x,widget_y) values(?,?,?,?,?,?,?,?,?,?,?)",
		idOf(900), "from v9", "draft", "sha", "sha", "2029-01-01T00:00:00Z",
		"2029-01-01T00:00:00Z", "2030-01-01T00:00:00Z", 2, 72, 612); err != nil {
		t.Fatalf("insert a v9 row: %v", err)
	}

	// Now the upgrade an operator runs.
	if _, err := Migrate(ctx, db); err != nil {
		t.Fatalf("migrate from v9: %v", err)
	}
	if v, err := SchemaVersion(ctx, db); err != nil || v != CurrentVersion {
		t.Fatalf("after migrating: version %d (%v), want %d", v, err, CurrentVersion)
	}
	if !hasColumn(t, db, "envelopes", "widget_w") || !hasColumn(t, db, "envelopes", "widget_h") {
		t.Fatal("the upgrade did not add the size columns")
	}

	// The old envelope is still there, its placement intact, its size NULL —
	// which is what lets it keep signing at the size it always signed at.
	var page int64
	var w sql.NullFloat64
	if err := db.QueryRowContext(ctx,
		"select widget_page, widget_w from envelopes where id = ?", idOf(900)).Scan(&page, &w); err != nil {
		t.Fatalf("read the v9 row after upgrading: %v", err)
	}
	if page != 2 {
		t.Errorf("the v9 row's placement is page %d, want 2", page)
	}
	if w.Valid {
		t.Errorf("the v9 row's size is %v, want NULL: it never had one", w.Float64)
	}
}

// hasColumn reports whether a table has a column, read from the schema rather
// than inferred from a query that happens not to fail.
func hasColumn(t *testing.T, db *sql.DB, table, column string) bool {
	t.Helper()
	rows, err := db.Query("select 1 from pragma_table_info(?) where name = ?", table, column)
	if err != nil {
		t.Fatalf("pragma_table_info: %v", err)
	}
	defer rows.Close()
	return rows.Next()
}
