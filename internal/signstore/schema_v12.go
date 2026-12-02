package signstore

import (
	"context"
	"database/sql"
)

// Schema version 12: which drawn area each party signs in.
//
// Before this, an envelope had one widget for every party, so a document whose
// parties each need their own signature area had nowhere to put the second one:
// the first party took the anchored field and the rest fell back to a stack in
// the bottom-left corner of page 1, however many pages the form had. Operators
// reported the signature "back to the first page" — it was, for everyone but the
// party whose field happened to be on page 1.
//
// The column holds a field name rather than a rectangle. The name is what the
// designer's box becomes when it is written into the PDF, so the placement and
// the thing being placed are the same fact in one place, and a box that moves is
// a box whose rectangle changed rather than a row whose coordinates went stale.
// It also survives the fill and the certification steps, which add pages and
// shift byte offsets but never rename a field.
//
// Empty means "the drafter drew no area for this party", which is what every
// party row written before this version holds, and what the signing service
// reads as "choose for me" — the old default column, unchanged.
const schemaV12 = `
ALTER TABLE parties ADD COLUMN sig_field TEXT NOT NULL DEFAULT '';
`

func init() {
	migrations = append(migrations, migration{
		version: 12,
		apply: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, schemaV12)
			return err
		},
	})
}
