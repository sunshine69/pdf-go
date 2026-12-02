package signstore

import (
	"context"
	"errors"
	"fmt"
)

// Layout is one box an operator drew on a document.
//
// x and y are the lower-left corner in PDF points, origin at the bottom-left of
// the page, y upwards — the same convention the extract schema's rect uses. The
// designer's screen has its origin at the top-left, so the conversion happens at
// the browser edge and never in here: two conversions in the middle would be two
// chances to get it wrong.
type Layout struct {
	DocumentSHA  string  `json:"-"`
	Page         int     `json:"page"`
	Kind         string  `json:"kind"`
	Name         string  `json:"name"`
	X            float64 `json:"x"`
	Y            float64 `json:"y"`
	W            float64 `json:"w"`
	H            float64 `json:"h"`
	Required     bool    `json:"required"`
	DefaultValue string  `json:"default_value,omitempty"`
	CreatedBy    string  `json:"-"`
	CreatedAt    string  `json:"-"`
}

// layoutKinds is what this build knows how to draw onto a PDF. A kind outside
// this list is stored nowhere: the designer offers Text and Signature, and a
// checkbox is a different annotation subtype with a different appearance stream,
// so accepting "checkbox" here would save a row that the fielded step cannot
// honour and would then silently produce a text box.
//
// "signature" is a /FT/Sig field rather than a text one. It holds nothing until
// the signing pass stamps it, which is why its box is also what decides where
// that party's signature lands — see Party.SigField.
var layoutKinds = map[string]bool{"text": true, "signature": true}

// ErrDuplicateLayoutName reports a set that names two boxes the same thing.
//
// It is a distinct error rather than a wrapped sqlite message because the API
// has to answer 400 with a field name, and matching on a driver's text is how a
// rename of an upstream error string turns into a wrong error being shown to an
// operator.
var ErrDuplicateLayoutName = errors.New("signstore: two drawn fields share a name")

// ValidateLayout rejects a box that cannot be drawn or cannot be named, before
// anything is written.
//
// The page check is a floor rather than a ceiling — the store has no idea how
// many pages a PDF has, and the designer already knows and has already drawn the
// thumbnail. The size check is not pedantry: a zero-width box is invisible on
// screen and a zero-height appearance stream is what makes a viewer draw nothing
// at all, so "I drew a field and it is not there" becomes a bug report against
// the PDF rather than a validation message at the point of the mistake.
func ValidateLayout(l Layout, maxPage int) error {
	if !layoutKinds[l.Kind] {
		return fmt.Errorf("layout kind %q is not supported (want \"text\")", l.Kind)
	}
	if l.Name == "" {
		return errors.New("layout name is required")
	}
	if l.Page < 1 {
		return fmt.Errorf("layout page must be 1 or more, got %d", l.Page)
	}
	if maxPage > 0 && l.Page > maxPage {
		return fmt.Errorf("layout page %d is past the document's %d page(s)", l.Page, maxPage)
	}
	if !(l.W > 0) || !(l.H > 0) {
		// !(x > 0) rather than x <= 0 so NaN is caught here too. A box drawn by
		// dragging cannot be NaN, but this is also the API's door, and a JSON
		// body can say anything.
		return fmt.Errorf("layout %q needs a positive width and height, got %gx%g",
			l.Name, l.W, l.H)
	}
	return nil
}

// ReplaceLayout stores a document's whole set of drawn boxes, replacing whatever
// was there.
//
// The set, not a patch: the designer holds the entire drawing on screen, and a
// patch would need a way to say "and remove these three", which is the same
// information in a form that can drift from the screen. The save is exactly what
// the operator is looking at.
//
// It is one transaction, and the delete follows the inserts' validation rather
// than preceding them, so a set that fails — a repeated name, a zero-height box
// — leaves the previous drawing intact. A failed save that clears the screen is
// the worst possible outcome here: hours of placement, gone because of one typo.
func (s *Store) ReplaceLayout(ctx context.Context, documentSHA, createdBy string, set []Layout, maxPage int) error {
	if documentSHA == "" {
		return errors.New("signstore: document sha is required")
	}
	// Checked before the transaction opens. Every one of these is the caller's
	// mistake, and answering it should not have touched the database.
	seen := make(map[string]bool, len(set))
	for i, l := range set {
		// The index is 1-based because the message goes to a person counting boxes
		// on a screen, and a save carries no field name for the client to bind to
		// when the name itself is what is wrong.
		if err := ValidateLayout(l, maxPage); err != nil {
			return fmt.Errorf("box %d of %d: %w", i+1, len(set), err)
		}
		if seen[l.Name] {
			return fmt.Errorf("%w: %q", ErrDuplicateLayoutName, l.Name)
		}
		seen[l.Name] = true
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // after Commit this is a no-op

	if _, err := tx.ExecContext(ctx,
		"delete from form_layouts where document_sha = ?", documentSHA); err != nil {
		return err
	}
	now := timeNow()
	for _, l := range set {
		if _, err := tx.ExecContext(ctx,
			`insert into form_layouts
			 (document_sha, page, kind, name, x, y, w, h, required, default_value, created_by, created_at)
			 values(?,?,?,?,?,?,?,?,?,?,?,?)`,
			documentSHA, l.Page, l.Kind, l.Name, l.X, l.Y, l.W, l.H,
			l.Required, l.DefaultValue, createdBy, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetLayout reads a document's drawn boxes, in the order they were drawn.
//
// Insertion order rather than name order or page order: the designer numbers its
// fields "Text Field 1", "Text Field 2" in the order they were drawn, and a list
// that arrives in a different order than the screen drew them makes those numbers
// look shuffled. Page-then-x would be tidier on paper and worse to work against.
//
// An empty set is not an error. A document with no drawn boxes is the normal
// state of a document that has not been designed yet.
func (s *Store) GetLayout(ctx context.Context, documentSHA string) ([]Layout, error) {
	if documentSHA == "" {
		return nil, errors.New("signstore: document sha is required")
	}
	rows, err := s.db.QueryContext(ctx,
		`select page, kind, name, x, y, w, h, required, default_value, created_by, created_at
		 from form_layouts where document_sha = ? order by id`, documentSHA)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Layout{} // not nil: the API answers [] for "nothing drawn", not null
	for rows.Next() {
		var l Layout
		var req int
		if err := rows.Scan(&l.Page, &l.Kind, &l.Name, &l.X, &l.Y, &l.W, &l.H,
			&req, &l.DefaultValue, &l.CreatedBy, &l.CreatedAt); err != nil {
			return nil, err
		}
		l.Required = req != 0
		l.DocumentSHA = documentSHA
		out = append(out, l)
	}
	return out, rows.Err()
}
