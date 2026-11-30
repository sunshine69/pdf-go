package signstore

import (
	"context"
	"database/sql"
)

// Schema version 10: the size of the signature box the drafter asked for.
//
// v7 added the placement — a field name, a page, an x and a y — and both the
// create and the batch use all four. What was missing is the size: signpdf draws
// an appearance and places it in a rectangle, and the rectangle's width and
// height have never been carried anywhere. Every signature this system has ever
// produced is therefore 220x80, the library default, however the caller asked.
//
// Two nullable REALs, following v7 exactly: NULL means "the drafter named no
// size", which is what every existing envelope means, and which signpdf reads as
// "use the default". Nothing that exists today changes behaviour when these are
// added, because nothing reads them until the batch does.
//
// Stored on the envelope rather than derived, for the same reason v7 stored the
// coordinates: a signature box the drafter placed and sized is a fact about the
// envelope, and re-deriving it at signing time would mean trusting the template
// to still look the way it did when the envelope was created.
const schemaV10 = `
ALTER TABLE envelopes ADD COLUMN widget_w REAL;
ALTER TABLE envelopes ADD COLUMN widget_h REAL;
`

func init() {
	migrations = append(migrations, migration{
		version: 10,
		apply: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, schemaV10)
			return err
		},
	})
}
