package signstore

import (
	"context"
	"database/sql"
)

// Schema version 11: the boxes an operator drew on a document that has no fields.
//
// Steps 15 and 16 read a form out of a PDF. The documents operators actually
// hold — a QLD tenancy agreement, most scans — carry no AcroForm at all, so the
// workbench has nothing to list and the operator has to *draw* the fields. A
// drawn box exists in no file until the fielded PDF is written, so this table is
// the only place the drawing lives.
//
// document_sha rather than envelope_id: the drawing is done before there is an
// envelope, and one drawing may be sent to several groups. It is also what makes
// the layout safe to reuse — if the bytes change, the sha changes, and the old
// boxes stop being attached rather than silently pointing at a different page.
//
// default_value, not value. The text typed into a box here is a default for the
// template. One layout sent to five groups with five different sets of names
// means five sets of answers, and those belong to the filled PDF, not to a
// column on the layout. Naming the column `value` would invite someone to read
// it back as an answer.
//
// UNIQUE (document_sha, name) is the whole of the name-uniqueness rule. The
// designer generates names as "Text Field 1", "Text Field 2", matching the
// convention PDF editors use, and the API refuses a create that collides rather
// than renaming it behind the operator's back: two fields with one name are one
// field as far as any viewer is concerned, and the second silently wins.
const schemaV11 = `
CREATE TABLE IF NOT EXISTS form_layouts (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  document_sha  TEXT NOT NULL,
  page          INTEGER NOT NULL,
  kind          TEXT NOT NULL,
  name          TEXT NOT NULL,
  x             REAL NOT NULL,
  y             REAL NOT NULL,
  w             REAL NOT NULL,
  h             REAL NOT NULL,
  required      INTEGER NOT NULL DEFAULT 0,
  default_value TEXT NOT NULL DEFAULT '',
  created_by    TEXT NOT NULL DEFAULT '',
  created_at    TEXT NOT NULL,
  UNIQUE (document_sha, name)
);
CREATE INDEX IF NOT EXISTS idx_form_layouts_sha ON form_layouts(document_sha);
`

func init() {
	migrations = append(migrations, migration{
		version: 11,
		apply: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, schemaV11)
			return err
		},
	})
}
