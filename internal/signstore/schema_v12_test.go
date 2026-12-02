package signstore

import (
	"context"
	"database/sql"
	"testing"
)

// Schema v12: which drawn area each party signs in.
//
// One column, and the interesting part of it is what an empty value means. A
// party row written before this version holds '', and the signing service has to
// read that as "choose for me" rather than "sign in a field called empty" — the
// upgrade must not change where an existing envelope's signatures land.
//
// The other half is that the column is NOT NULL with a default. The alternative,
// a nullable TEXT, would make every reader decide what NULL means, and the two
// writers of this table (the store's CreateParty and create's transaction in
// internal/signflow) would each have to agree on it. A default leaves nothing to
// decide: a row always has a value, and '' is the value for "nothing was drawn".

// hasIndex is the counterpart to hasColumn for a schema change that adds an
// index rather than a column — v12 adds neither, but the check is what proves a
// fresh database and an upgraded one are the same shape, which is the question
// this file asks.
func freshAtCurrent(t *testing.T) *sql.DB {
	t.Helper()
	db, err := Open(t.Context(), t.TempDir()+"/signsrv.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := Migrate(t.Context(), db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if v, err := SchemaVersion(t.Context(), db); err != nil || v != CurrentVersion {
		t.Fatalf("fresh database is at version %d (%v), want %d", v, err, CurrentVersion)
	}
	return db
}

func TestFreshDatabaseGivesPartiesASigFieldColumn(t *testing.T) {
	db := freshAtCurrent(t)
	if !hasColumn(t, db, "parties", "sig_field") {
		t.Fatal("parties has no sig_field column: a party whose designer drew an " +
			"area cannot record it, and the batch falls back to the default column")
	}
	// NOT NULL: a reader must never choose between NULL and ''.
	var notNull int
	if err := db.QueryRow(
		`select count(*) from pragma_table_info('parties') where name = 'sig_field' and "notnull" = 1`,
	).Scan(&notNull); err != nil {
		t.Fatalf("pragma: %v", err)
	}
	if notNull != 1 {
		t.Error("parties.sig_field is nullable, so every reader has to decide what NULL means")
	}
}

// Every party row in a fresh database is empty unless a caller writes a name —
// including a row built by CreateParty, which does not mention the column.
func TestAPartyWithNoDrawnAreaReadsBackEmpty(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	env := &Envelope{ID: idOf(1200), Title: "boxes", Status: StatusDraft,
		ExpiresAt: "2030-01-01T00:00:00Z", WidgetPage: 1, WidgetX: 60, WidgetY: 60}
	if err := s.CreateEnvelope(ctx, env); err != nil {
		t.Fatalf("create envelope: %v", err)
	}
	// One party who drew nothing, one who drew something. The empty one is the
	// row every pre-v12 envelope holds.
	for _, p := range []*Party{
		{ID: idOf(1201), EnvelopeID: env.ID, OrderIdx: 1, Email: "a@x.test", Name: "Ann",
			Status: PartyInvited, TokenHash: "h1", TokenExpires: "2030-01-01T00:00:00Z"},
		{ID: idOf(1202), EnvelopeID: env.ID, OrderIdx: 2, Email: "b@x.test", Name: "Bob",
			Status: PartyInvited, TokenHash: "h2", TokenExpires: "2030-01-01T00:00:00Z", SigField: "Bob"},
	} {
		if err := s.CreateParty(ctx, p); err != nil {
			t.Fatalf("create party %q: %v", p.Name, err)
		}
	}

	got, err := s.ListParties(ctx, env.ID)
	if err != nil {
		t.Fatalf("list parties: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("%d parties, want 2", len(got))
	}
	if got[0].SigField != "" {
		t.Errorf("a party with nothing drawn reads SigField %q, want \"\"", got[0].SigField)
	}
	if got[1].SigField != "Bob" {
		t.Errorf("SigField read back %q, want \"Bob\"", got[1].SigField)
	}
}

// The upgrade path an operator actually takes: a live database at v11, holding
// parties mid-signing, gains the column and keeps its envelopes where they were.
func TestMigrateFromV11KeepsExistingPartiesUnplaced(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, t.TempDir()+"/signsrv.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	if _, err := db.ExecContext(ctx,
		"create table if not exists settings(key text primary key, value text not null, updated_at text)"); err != nil {
		t.Fatalf("settings: %v", err)
	}
	for _, m := range orderedMigrations() {
		if m.version > 11 {
			break
		}
		if err := migrateOne(ctx, db, m); err != nil {
			t.Fatalf("migration %d: %v", m.version, err)
		}
	}
	if v, err := SchemaVersion(ctx, db); err != nil || v != 11 {
		t.Fatalf("fixture is at version %d (%v), want 11", v, err)
	}
	if hasColumn(t, db, "parties", "sig_field") {
		t.Fatal("the v11 fixture already has sig_field; the fixture is not at v11")
	}

	// The parent row, because foreign_keys is on and parties is a child.
	if _, err := db.ExecContext(ctx,
		"insert into envelopes(id,title,status,template_sha,current_sha,created_at,updated_at,expires_at)"+
			" values(?,?,?,?,?,?,?,?)",
		idOf(1211), "from v11", "ready", "sha", "sha", "2029-01-01T00:00:00Z",
		"2029-01-01T00:00:00Z", "2030-01-01T00:00:00Z"); err != nil {
		t.Fatalf("insert a v11 envelope: %v", err)
	}

	// A party as v11 stored one: consented, link delivered, no drawn area.
	if _, err := db.ExecContext(ctx,
		"insert into parties(id,envelope_id,order_idx,email,name,status,token_hash,token_expires_at)"+
			" values(?,?,?,?,?,?,?,?)",
		idOf(1210), idOf(1211), 1, "a@x.test", "Ann", "consented", "hash",
		"2030-01-01T00:00:00Z"); err != nil {
		t.Fatalf("insert a v11 party: %v", err)
	}

	if _, err := Migrate(ctx, db); err != nil {
		t.Fatalf("migrate from v11: %v", err)
	}
	if v, err := SchemaVersion(ctx, db); err != nil || v != CurrentVersion {
		t.Fatalf("after migrating: version %d (%v), want %d", v, err, CurrentVersion)
	}
	if !hasColumn(t, db, "parties", "sig_field") {
		t.Fatal("the upgrade did not add sig_field")
	}

	// The old party survives with an empty area, which is the value the signing
	// service reads as "the default column" — the upgrade must not move it.
	var sigField sql.NullString
	var status string
	if err := db.QueryRowContext(ctx,
		"select sig_field, status from parties where id = ?", idOf(1210)).
		Scan(&sigField, &status); err != nil {
		t.Fatalf("read the upgraded party: %v", err)
	}
	if sigField.String != "" || sigField.Valid != true {
		t.Errorf("a v11 party reads sig_field %q (valid %v); want \"\" and present, so "+
			"the batch keeps signing them in the default column", sigField.String, sigField.Valid)
	}
	if status != "consented" {
		t.Errorf("status read back %q after the upgrade, want \"consented\"", status)
	}
}
