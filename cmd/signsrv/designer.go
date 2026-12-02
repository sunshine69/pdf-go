package main

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/sunshine69/pdf-go/internal/formsrv"
	"github.com/sunshine69/pdf-go/internal/pdf"
	"github.com/sunshine69/pdf-go/internal/signstore"
)

// The form designer: the document before the envelope, and the boxes the
// operator draws on it.
//
// Steps 15 and 16 read a form out of a PDF. The documents operators actually
// hold — a QLD tenancy agreement, most scans — carry no AcroForm, so there is
// nothing to read and the boxes have to be drawn. A drawn box exists in no file
// until `fielded` writes one, which is why this is the only place in the service
// that stores a drawing, and why everything here is keyed by the document's sha
// rather than by an envelope id: the drawing happens before there is an envelope
// to attach it to.
//
// The reads ride envelope:read and the writes envelope:write — the same scope
// POST /api/v1/envelopes asks for. That is deliberate, and it is why dispatch is
// a thin call into the create path rather than a second implementation: if the
// designer could send and a client key could not, the same action would be
// reachable from the browser and refused from the API.

// drawnFields converts stored boxes into the rectangles pdf.Feated draws.
//
// The storage holds x, y, w, h because that is what a drag produces and what an
// operator reasons about; a PDF widget rectangle is two corners. Converting in
// one place matters because the same numbers appear in the preview overlay and
// in the fielded PDF, and a mistake in one and not the other is a field that
// looks right on screen and lands somewhere else in the file.
func drawnFields(layout []signstore.Layout) []pdf.DrawnField {
	out := make([]pdf.DrawnField, 0, len(layout))
	for _, l := range layout {
		out = append(out, pdf.DrawnField{
			Name: l.Name,
			Page: l.Page,
			Rect: [4]float64{l.X, l.Y, l.X + l.W, l.Y + l.H},
			Text: l.DefaultValue,
			Sig:  l.Kind == "signature",
		})
	}
	return out
}

// designerExistingFields lists the fields a document already has, in the shape
// the overlay draws them in.
//
// A parse failure is not an error and returns no fields. The upload has already
// proved these bytes are a PDF whose pages can be counted; a form this reader
// cannot parse is a document with nothing to overlay, and refusing the upload
// over it would deny the designer to every badly-authored AcroForm in the wild.
// The caller logs the count, so a form that silently overlaid nothing is still
// visible in the log.
func designerExistingFields(data []byte) []formsrv.Field {
	ex, err := formsrv.Extract(data)
	if err != nil {
		return []formsrv.Field{}
	}
	return ex.Fields
}

// designerUpload stores the uploaded PDF and answers what it is.
//
// The response is the client's whole starting position: the sha every later call
// is keyed by, the page count the thumbnails are drawn from, and the layout
// already drawn on these bytes — so reopening a document continues the drawing
// instead of starting a new one, which is the difference between a designer and
// a canvas.
func (s *server) designerUpload(w http.ResponseWriter, r *http.Request) {

	data, ok := s.templatePart(w, r)
	if !ok {
		return
	}
	pages, err := pdf.PageCount(data)
	if err != nil {
		writeField(w, "template", err.Error(), "a PDF file")
		s.logJSON(slog.LevelWarn, "designer upload refused", "actor", actor(r), "bytes", len(data))
		return
	}
	// A bond lodgement prints the same boxes once per lodgement and names both
	// sets the same, so typing in page 1's "name" fills page 2's. That is the PDF
	// spec working, not a defect, but it makes the form unusable for its own
	// purpose and gives the operator no way to see or break the sharing. The split
	// happens here, before anything is stored, so every later call — the overlay,
	// the layout save, the preview, the dispatch — works on a document whose boxes
	// are already one field apiece.
	data, renames, err := pdf.SplitSharedBytes(data)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "document", "the form could not be prepared", "")
		s.logJSON(slog.LevelWarn, "designer split failed", "actor", actor(r), "bytes", len(data))
		return
	}
	sha, err := s.store.PutPDF(data)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "storage", "the document could not be stored", "")
		return
	}
	layout, err := s.store.GetLayout(r.Context(), sha)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "storage", "the layout could not be read", "")
		return
	}
	// The document's own fields ride along with the saved drawing. The designer
	// has always assumed the upload was fieldless — that is what it is for — and
	// a fieldless scan still gets an empty list here. But most of what operators
	// actually open does have an AcroForm, sometimes a partial one, and an
	// overlay is the only way they can see what is already there: otherwise the
	// paper looks blank, they draw over an existing name, and the save is
	// refused by a rule about duplicates they cannot see the reason for.
	fields := designerExistingFields(data)

	s.logJSON(slog.LevelInfo, "designer upload", "actor", actor(r),
		"sha", sha, "pages", pages, "drawn", len(layout), "fields", len(fields),
		"split", len(renames), "request", requestID(r.Context()))

	writeJSON(w, http.StatusOK, map[string]any{
		"sha":      sha,
		"pages":    pages,
		"bytes":    len(data),
		"layouts":  layout,
		"fields":   fields,
		"split":    renames,
		"filename": r.FormValue("filename"),
		"request":  requestID(r.Context()),
	})
}

// designerDocument serves the stored PDF, so pdf.js can draw the page and every
// thumbnail from one response rather than one request per page.
//
// The sha IS the identity of the bytes, so the ETag is the sha: a revalidation
// cannot be answered more cheaply, because the file cannot have changed without
// becoming a different sha. The middleware's blanket `Cache-Control: no-store`
// on every /api/ path is overridden here and only here — a document named by its
// own hash is the one response in this API that cannot go stale, and the
// alternative is refetching a 2 MB PDF on each page of a twenty page form.
// `private` keeps that copy in the browser that had the token to fetch it.
func (s *server) designerDocument(w http.ResponseWriter, r *http.Request) {
	sha := r.PathValue("sha")
	data, err := s.store.GetPDF(sha)
	if err != nil {
		writeProblem(w, http.StatusNotFound, "document", "no document with that sha", "")
		return
	}
	etag := `"` + sha + `"`
	if r.Header.Get("If-None-Match") == etag {
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h := w.Header()
	h.Set("Cache-Control", "private, max-age=3600")
	h.Set("ETag", etag)
	h.Set("Content-Type", "application/pdf")
	h.Set("Content-Disposition", `inline; filename="`+sha[:16]+`.pdf"`)
	w.Write(data)
}

// designerLayoutSave writes the drawing: the whole set, not a patch, because the
// screen holds the whole set. A patch would need a way to say "and delete these
// three", which is the same information in a form that can drift from what the
// operator is looking at.
//
// The body is a JSON document rather than multipart form fields, because the
// payload is a tree of boxes and the designer already holds it as JSON; taking
// the create form's shape here would make the client re-encode a drawing into
// form values to satisfy a handler that then decodes them back.
func (s *server) designerLayoutSave(w http.ResponseWriter, r *http.Request) {
	sha := r.PathValue("sha")
	// A twenty page agreement runs to a few hundred boxes at most, and they are
	// numbers and short names. The cap stops an unbounded body being read; it is
	// not meant to be generous.
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var body struct {
		Boxes []signstore.Layout `json:"boxes"`
		// max_pages is optional and only ever a check. The client drew these
		// boxes on pages it has already rendered, so a page number past the end
		// means the two disagree — a document re-uploaded while an old drawing
		// was still in memory — and the server is the one that counted the pages.
		MaxPages int `json:"max_pages"`
	}
	if err := dec.Decode(&body); err != nil {
		writeField(w, "boxes", "the JSON could not be read: "+err.Error(),
			`{"boxes":[{"name":"Text Field 1","page":1,"kind":"text","x":60,"y":700,"w":200,"h":24}]}`)
		return
	}
	if body.MaxPages < 0 {
		writeField(w, "max_pages", "must be zero or more", "0 means do not check the page number")
		return
	}

	if err := s.store.ReplaceLayout(r.Context(), sha, actor(r), body.Boxes, body.MaxPages); err != nil {
		if errors.Is(err, signstore.ErrDuplicateLayoutName) {
			writeField(w, "boxes.name", strings.TrimPrefix(err.Error(), "signstore: "),
				`two drawn fields cannot share a name; the designer numbers them "Text Field 1", "Text Field 2", ...`)
			return
		}
		// Everything else is what ValidateLayout raised: already specific, and
		// already names the box. It goes through as it is rather than being
		// flattened into something vaguer.
		writeField(w, "boxes", strings.TrimPrefix(err.Error(), "signstore: "),
			`a box needs a name, a page from 1, a kind of "text", and a positive width and height`)
		return
	}

	s.logJSON(slog.LevelInfo, "designer layout saved", "actor", actor(r),
		"sha", sha, "boxes", len(body.Boxes), "request", requestID(r.Context()))
	writeJSON(w, http.StatusOK, map[string]any{"sha": sha, "boxes": len(body.Boxes)})
}

// designerLayoutRead answers the question a reopened document asks: what did I
// draw here? An empty set is a normal answer, not a 404 — a document nobody has
// designed yet is the common case.
func (s *server) designerLayoutRead(w http.ResponseWriter, r *http.Request) {
	sha := r.PathValue("sha")
	layout, err := s.store.GetLayout(r.Context(), sha)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "storage", "the layout could not be read", "")
		return
	}
	// The overlay is the same on resume as on upload. The client asks for the
	// document bytes separately, so the fields have to come from the stored copy
	// here — a resume that drew the saved boxes but not the file's own fields
	// would show the operator half the truth, which is worse than showing none.
	data, err := s.store.GetPDF(sha)
	if err != nil {
		writeProblem(w, http.StatusNotFound, "document", "no document with that sha", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sha": sha, "boxes": layout, "fields": designerExistingFields(data),
	})
}

// designerFielded writes the drawn boxes into the PDF as real form fields and
// returns the sha of the result.
//
// This is the step that turns a drawing into something a signer can type into.
// The artefact is stored rather than returned as bytes, because it is what
// dispatch hands to create as the template: the envelope then carries the hash of
// a PDF that already has the fields, and nothing downstream has to know an
// operator drew them.
func (s *server) designerFielded(w http.ResponseWriter, r *http.Request) {
	fielded, n, err := s.fieldedBytes(r)
	if err != nil {
		if errors.Is(err, errNoDesignerDoc) {
			writeProblem(w, http.StatusNotFound, "document", "no document with that sha", "")
			return
		}
		writeField(w, "boxes", strings.TrimPrefix(err.Error(), "pdf: "),
			"re-upload the document and check the page numbers")
		return
	}
	sha, err := s.store.PutPDF(fielded)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "storage", "the fielded document could not be stored", "")
		return
	}
	s.logJSON(slog.LevelInfo, "designer fielded", "actor", actor(r),
		"sha", r.PathValue("sha"), "fielded_sha", sha, "fields", n)
	writeJSON(w, http.StatusOK, map[string]any{
		"sha": r.PathValue("sha"), "fielded_sha": sha, "fields": n, "bytes": len(fielded),
	})
}

// errNoDesignerDoc distinguishes "that document was never uploaded" from "the
// drawing cannot be drawn". The first is a 404 on the path; the second is a 400
// on the boxes, because it is the operator's drawing that is wrong.
var errNoDesignerDoc = errors.New("designer: no such document")

// designerSigBoxes is the signature half of the drawing: the boxes that were
// saved as kind "signature", in document coordinates.
//
// They are read from the layout rather than from the fielded PDF because this is
// the request that saves them, and the dispatch needs them to say which party
// signs in which box before the envelope rows are written. The batch reads the
// rectangles back out of the document it signs instead, so nothing here needs to
// survive the fill and the certification.
func (s *server) designerSigBoxes(r *http.Request) ([]pdf.SignatureBox, error) {
	layout, err := s.store.GetLayout(r.Context(), r.PathValue("sha"))
	if err != nil {
		return nil, err
	}
	out := []pdf.SignatureBox{}
	for _, l := range layout {
		if l.Kind != "signature" {
			continue
		}
		out = append(out, pdf.SignatureBox{
			Name: l.Name,
			Page: l.Page,
			Rect: [4]float64{l.X, l.Y, l.X + l.W, l.Y + l.H},
		})
	}
	return out, nil
}

// fieldedBytes reads the stored document and its layout and writes the boxes
// onto the PDF. Shared by the endpoint that hands the artefact back and the one
// that sends it, so both draw the same bytes.
func (s *server) fieldedBytes(r *http.Request) ([]byte, int, error) {
	data, err := s.store.GetPDF(r.PathValue("sha"))
	if err != nil {
		return nil, 0, errNoDesignerDoc
	}
	layout, err := s.store.GetLayout(r.Context(), r.PathValue("sha"))
	if err != nil {
		return nil, 0, err
	}
	fields := drawnFields(layout)
	out, err := pdf.Fielded(data, fields)
	if err != nil {
		return nil, 0, err
	}
	return out, len(fields), nil
}

// designerSend is the Send button.
//
// It takes the same multipart body as POST /api/v1/envelopes — spec, parties,
// title, expires_in — with one field missing: no `template`, because the
// template is whatever the operator just drew on this document. Reusing
// decodeCreate and createAndAnswer rather than accepting a JSON echo of the
// create shape is what keeps this honest: consent, the gate checks, the audit
// trail and the mail queue all run exactly once for one send, and a create rule
// can only ever live in one place.
func (s *server) designerSend(w http.ResponseWriter, r *http.Request) {
	// The form is read for its spec and parties. There is no template part to
	// read: the template is the document the operator drew on, which the path
	// already names. A client that does send one gets a refusal rather than a
	// shrug — a 201 over an ignored 2 MB upload is how someone spends an
	// afternoon wondering which copy of the PDF the parties actually signed.
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	if err := r.ParseMultipartForm(maxUpload); err != nil {
		writeProblem(w, http.StatusBadRequest, "body", "the form could not be read",
			"multipart/form-data with fields spec, parties, title — the template is drawn, not uploaded")
		return
	}
	defer r.MultipartForm.RemoveAll()

	if f := r.MultipartForm.File; f != nil {
		if _, sent := f["template"]; sent {
			writeField(w, "template", "not accepted here",
				"the template is the document drawn on; send it to /designer/upload first")
			return
		}
	}

	body, ok := s.decodeCreate(w, r, fillOptional)
	if !ok {
		return
	}
	fielded, n, err := s.fieldedBytes(r)
	if err != nil {
		if errors.Is(err, errNoDesignerDoc) {
			writeProblem(w, http.StatusNotFound, "document", "no document with that sha", "")
			return
		}
		writeField(w, "boxes", strings.TrimPrefix(err.Error(), "pdf: "),
			"re-upload the document and check the page numbers")
		return
	}
	if n == 0 && len(body.Fill.Values) == 0 {
		// An empty drawing is not "a form with no fields". fieldedBytes returns
		// the stored bytes untouched when there is nothing to add, so without
		// this the request would dispatch the *original upload* under the
		// operator's title with the log and the audit claiming the designer
		// produced it. A template that arrived fieldless gets a 400 from create's
		// "has no fillable fields" a step later, which is at least a refusal; a
		// template that arrived with its own AcroForm would be accepted, and the
		// parties would be sent the fields the file shipped with rather than any
		// the operator drew.
		//
		// A document that ships its own fields is dispatched from the designer
		// through the other door: nothing drawn, but values typed into the
		// controls the file already has. That is legitimate, and it is what the
		// len(values) half of the test above distinguishes — a send with no boxes
		// and no values has contributed nothing, whatever the file holds.
		writeField(w, "boxes", "nothing is drawn",
			"save a layout with at least one box, or type into the fields the document already has")
		return
	}

	boxes, err := s.designerSigBoxes(r)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "the layout read failed", "")
		return
	}
	body.SigBoxes = boxes

	s.logJSON(slog.LevelInfo, "designer dispatch requested", "document", r.PathValue("sha"),
		"boxes", n, "actor", actor(r), "request", requestID(r.Context()))
	s.createAndAnswer(w, r, actor(r), fielded, body)
}
