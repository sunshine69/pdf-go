package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sunshine69/pdf-go/internal/pdf"
	"github.com/sunshine69/pdf-go/internal/schema"
	"github.com/sunshine69/pdf-go/internal/signauth"
	"github.com/sunshine69/pdf-go/internal/signflow"
	"github.com/sunshine69/pdf-go/internal/signpdf"
	"github.com/sunshine69/pdf-go/internal/signstore"
)

// The envelope endpoints. Create is the only endpoint that writes PDF bytes,
// so it is the one place in the server where the signing service is reached.
// Everything else reads.
//
// The signing service is built once at startup and shared: the CA key is read
// only when signing, and pdfsign opens a fresh document per call, so the
// service is safe for concurrent requests. A server without a keystore runs
// read-only: the create endpoint answers 503, and a read-only deployment (a
// web node in front of the signer) is a supported shape.

// signService builds the signing service from the config. It is called at
// startup, so a keystore that cannot be opened is reported at startup, not on
// the first create.
//
// The subject passed is firstStartCASubject, not cfg.CASubject: signpdf only
// consults a subject when it CREATES a keystore (internal/signpdf, LoadCAWith),
// so this changes nothing for an instance that has one and decides the name for
// an instance that does not. Passing the derived name here as well as in the
// first-start run means a CA created by `signsrv sign` on a fresh state
// directory carries the same identity as one created by `signsrv serve` — the
// subject is written once and for all, so the first command to touch an empty
// keystore must not be the one that fixes a worse name.
func signService(cfg *Config, log *slog.Logger) *signpdf.Service {
	fontData, fontName := selftestFont(cfg)
	s, err := signpdf.NewService(signpdf.Config{
		KeystoreDir: cfg.Keystore,
		CASubject:   firstStartCASubject(cfg),
		Passphrase:  cfg.KeystorePassphrase(),
		TSAURL:      cfg.TSAURL,
		FontData:    fontData,
		FontName:    fontName,
		Clock:       time.Now,
	})
	if err != nil {
		log.Error("signing service unavailable", "error", err,
			"keystore", cfg.Keystore, "create", "endpoint will answer 503")
		return nil
	}
	return s
}

// flowDeps builds the dependencies of one create call. The actor and the link
// base travel with the request, not with the service: they are per-call
// facts, and the signing service is shared.
func (s *server) flowDeps() *signflow.Deps {
	d := &signflow.Deps{
		Store:     s.store,
		Signer:    s.signer,
		Flow:      signflow.NewFlow(s.store),
		CertifyAs: "signsrv",
		Clock:     time.Now,
		Mail:      s.mail,
	}
	// A tsa_url the operator set after this process started is the TSA the
	// signatures from here on are stamped against. `sign` runs the batch in this
	// request, so the same rule has to apply here as in the worker.
	if s.signer != nil && s.store != nil {
		if url, err := s.store.GetSetting(context.Background(), "tsa_url"); err == nil &&
			url != "" && url != s.signer.TSAURL() {
			d.TSAOverride = url
		}
	}
	return d
}

// ---------------- create ----------------

// maxUpload is the create body limit. 20 MB of PDF plus the JSON fields, with
// room for the multipart framing.
const maxUpload = 22 << 20

// createBody is the decoded multipart form. The spec field is one JSON
// document holding the fill spec, the widget, the subject, and the message;
// parties is a JSON array. The fill JSON is the CLI fill format, so it decodes
// into schema.FillSpec directly — no second invented schema.
type createBody struct {
	Title     string          `json:"title"`
	ExpiresIn string          `json:"expires_in"`
	Fill      schema.FillSpec `json:"fill"`
	Widget    signflow.Widget `json:"widget"`
	Subject   string          `json:"subject"`
	Message   string          `json:"message"`
	Parties   []signflow.Party
	// SigBoxes are the signature areas the designer drew. The designer path
	// fills them from the saved layout; a raw create may send them too, and then
	// they are matched to the parties by name exactly as the designer's are.
	SigBoxes []pdf.SignatureBox `json:"sig_boxes"`
	// NotifyEmail is the drafter's address. It is on the form and in the spec
	// JSON, because the two paths that create an envelope (a raw POST and the
	// CLI, which packs its flags into spec) would otherwise disagree about
	// where it lives.
	NotifyEmail string `json:"notify_email"`
}

// handleCreateEnvelopes answers POST /api/v1/envelopes. The body is
// multipart/form-data: template (file), spec (JSON), parties (JSON), title,
// expires_in, send.
func (s *server) handleCreateEnvelopes(w http.ResponseWriter, r *http.Request) {
	claims := signauth.ClaimsFrom(r.Context())
	actor := "unknown"
	if claims != nil {
		actor = claims.Subject
	}

	if s.store == nil {
		writeProblem(w, http.StatusServiceUnavailable, "no_store",
			"the service has no database", "run signsrv migrate")
		return
	}
	if s.signer == nil {
		writeProblem(w, http.StatusServiceUnavailable, "no_keystore",
			"the service cannot sign", "check keystore_dir and the keystore passphrase")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	if err := r.ParseMultipartForm(maxUpload); err != nil {
		writeProblem(w, http.StatusBadRequest, "body", "the form could not be read",
			"multipart/form-data with fields template, spec, parties, title")
		return
	}
	defer r.MultipartForm.RemoveAll()

	file, _, err := r.FormFile("template")
	if err != nil {
		writeField(w, "template", "required", "upload the PDF as the template field")
		return
	}
	defer file.Close()
	template, err := io.ReadAll(io.LimitReader(file, maxUpload))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "body", "the template could not be read", "")
		return
	}

	body, ok := s.decodeCreate(w, r, fillRequired)
	if !ok {
		return
	}

	s.createAndAnswer(w, r, actor, template, body)
}

// createAndAnswer runs the create and writes its answer. It is a method rather
// than inline because the designer's Send button needs the identical thing and
// must not have its own copy: consent, the gate checks, the audit trail and the
// mail queue all hang off this one call, and a second implementation would be a
// second place for the consent wording to drift.
func (s *server) createAndAnswer(w http.ResponseWriter, r *http.Request, actor string,
	template []byte, body createBody) {

	req := signflow.CreateRequest{
		Template:    template,
		Title:       body.Title,
		Parties:     body.Parties,
		Widget:      body.Widget,
		Subject:     body.Subject,
		Message:     body.Message,
		Actor:       actor,
		LinkBase:    s.cfg.PublicURL,
		ExpiresIn:   linkTTL(s.cfg, body.ExpiresIn),
		NotifyEmail: body.NotifyEmail,
		SigBoxes:    body.SigBoxes,
	}
	req.Fill = body.Fill

	created, err := s.flowDeps().Create(r.Context(), req)
	if err != nil {
		s.answerCreateFailure(w, r, actor, err)
		return
	}

	s.logJSON(slog.LevelInfo, "envelope created", "envelope", created.Envelope.ID,
		"actor", actor, "parties", len(created.Links), "request", requestID(r.Context()))

	out := map[string]any{
		"envelope": envelopeViewOf(created.Envelope),
		"fill":     created.Fill,
		"links":    created.Links,
		"request":  requestID(r.Context()),
	}
	writeJSON(w, http.StatusCreated, out)
}

// fillRule decides whether an empty spec.fill is a mistake or the point.
type fillRule int

const (
	// fillRequired is the upload path. A caller who uploads a form and sends no
	// value, logo, or paint has almost certainly forgotten the --fill file, and
	// a 201 over an empty form is a party signing a blank page.
	fillRequired fillRule = iota
	// fillOptional is the designer path. There is no fill in that request by
	// construction: the payload is the drawing, which the server turned into
	// fields before this ran, and the operator is dispatching a blank form for
	// other people to fill. Refusing it would refuse the feature. Nothing
	// downstream depends on non-emptiness — the strict fill is strict about
	// *unknown* names, not about empty ones, and it is that name check which is
	// the real gate that the boxes became fields.
	fillOptional
)

// decodeCreate reads the JSON fields of the form. Every field is decoded
// against its own struct, so a bad parties array names the field.
func (s *server) decodeCreate(w http.ResponseWriter, r *http.Request, fill fillRule) (createBody, bool) {
	var out createBody

	title := r.FormValue("title")
	if title == "" {
		writeField(w, "title", "required", "a short name for the document, up to 200 characters")
		return out, false
	}
	out.Title = title

	spec := r.FormValue("spec")
	if spec == "" {
		writeField(w, "spec", "required", `{"fill":{"values":{...}},"widget":{...}}`)
		return out, false
	}
	// One JSON document, decoded once: the fill is the CLI fill JSON, the
	// widget and the mail text sit next to it.
	var doc struct {
		Fill        schema.FillSpec `json:"fill"`
		Widget      signflow.Widget `json:"widget"`
		Subject     string          `json:"subject"`
		Message     string          `json:"message"`
		NotifyEmail string          `json:"notify_email"`
	}
	if err := json.Unmarshal([]byte(spec), &doc); err != nil {
		writeField(w, "spec", "not JSON: "+err.Error(),
			`{"fill":{"values":{"field":"text"}}}`)
		return out, false
	}
	if fill == fillRequired &&
		len(doc.Fill.Values) == 0 && len(doc.Fill.Logos) == 0 && len(doc.Fill.Paints) == 0 {
		writeField(w, "spec.fill", "empty",
			"fill needs at least one value, logo, or paint")
		return out, false
	}
	out.Fill = doc.Fill
	out.Widget = doc.Widget
	out.Subject = doc.Subject
	out.Message = doc.Message
	// The form wins over the spec document: a caller who sets both is using the
	// form field as the switch and the document as the payload, and a value in
	// the field is the more visible of the two.
	if e := r.FormValue("notify_email"); e != "" {
		out.NotifyEmail = e
	} else {
		out.NotifyEmail = doc.NotifyEmail
	}

	parties := r.FormValue("parties")
	if parties == "" {
		writeField(w, "parties", "required",
			`[{"email":"a@x","name":"Ann","order":1,"reason":"I agree"}]`)
		return out, false
	}
	if err := json.Unmarshal([]byte(parties), &out.Parties); err != nil {
		writeField(w, "parties", "not a JSON array: "+err.Error(),
			`[{"email":"a@x","name":"Ann","order":1}]`)
		return out, false
	}

	out.ExpiresIn = r.FormValue("expires_in")
	return out, true
}

// answerCreateFailure maps a create error to an HTTP answer. A validation
// failure names the field; a conflict means the document was not in the state
// the request expected; anything else is a server fault, reported without
// leaking the internal message to the client.
func (s *server) answerCreateFailure(w http.ResponseWriter, r *http.Request, actor string, err error) {
	var v *signflow.ErrValidation
	if signflow.AsValidation(err, &v) {
		writeProblem(w, http.StatusBadRequest, "invalid_"+v.Field, v.Error(), v.Hint)
		return
	}
	if signflow.IsConflict(err) {
		writeProblem(w, http.StatusConflict, "state_conflict", err.Error(),
			"the envelope changed under the request")
		return
	}
	s.logJSON(slog.LevelError, "create failed", "actor", actor, "error", err,
		"request", requestID(r.Context()))
	writeProblem(w, http.StatusInternalServerError, "internal", "the create failed", "")
}

// ---------------- get / list ----------------

// envelopeViewOf renders an envelope row for the API. The ids of the stored
// PDFs are exposed as document_sha: a client that will download the document
// needs the hash to check what it got.
func envelopeViewOf(e *signstore.Envelope) envelopeView {
	return envelopeView{
		ID:          e.ID,
		Title:       e.Title,
		Status:      string(e.Status),
		CreatedAt:   e.CreatedAt,
		UpdatedAt:   e.UpdatedAt,
		ExpiresAt:   e.ExpiresAt,
		NotifyEmail: e.NotifyEmail,
	}
}

// ownsEnvelope answers the row-level question the scope guard cannot: the
// scope says a caller may use this endpoint, the created_by_subject column
// says whether this particular envelope is its own. Only machine clients are
// filtered. An admin carries every scope and is the one person who has to be
// able to open a client's stuck envelope, so the filter is skipped for them
// rather than widened.
//
// Every handler that reads or acts on one envelope has to ask this. A handler
// that forgets it does not fail loudly — it answers with someone else's
// document — so the question lives in one function that returns the answer and
// writes the refusal together, and the call site is a single if.
func (s *server) ownsEnvelope(w http.ResponseWriter, r *http.Request, env *signstore.Envelope) bool {
	claims := signauth.ClaimsFrom(r.Context())
	if claims != nil && claims.Role == signauth.RoleClient && env.CreatedBySubject != claims.Subject {
		// 404 rather than 403. The envelope id is the only capability a signing
		// link holder has, and a 403 would tell anyone guessing ids that the
		// envelope exists. "Not yours" and "does not exist" are the same answer.
		writeProblem(w, http.StatusNotFound, "not_found", "no envelope with this id", "")
		return false
	}
	return true
}

// handleGetEnvelope answers GET /api/v1/envelopes/{id}: the envelope, its
// parties in signing order, the revision chain, and the audit trail. A client
// sees only its own envelopes; an admin sees all.
func (s *server) handleGetEnvelope(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeProblem(w, http.StatusBadRequest, "invalid_id", "the envelope id is required",
			"a 32 character hex id, from the create response")
		return
	}

	env, err := s.store.GetEnvelope(r.Context(), id)
	if err == signstore.ErrNotFound {
		writeProblem(w, http.StatusNotFound, "not_found", "no envelope with this id", "")
		return
	}
	if err != nil {
		s.logJSON(slog.LevelError, "get envelope", "envelope", id, "error", err,
			"request", requestID(r.Context()))
		writeProblem(w, http.StatusInternalServerError, "internal", "the read failed", "")
		return
	}
	if !s.ownsEnvelope(w, r, env) {
		return
	}

	parties, err := s.store.ListParties(r.Context(), id)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "the parties read failed", "")
		return
	}
	revisions, err := s.store.ListRevisions(r.Context(), id)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "the revisions read failed", "")
		return
	}
	events, err := s.store.ListEvents(r.Context(), id)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "the events read failed", "")
		return
	}
	consents, err := s.store.ListConsents(r.Context(), id)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "the consents read failed", "")
		return
	}

	byParty := make(map[string]signstore.Consent, len(consents))
	for _, c := range consents {
		byParty[c.PartyID] = c
	}
	views := make([]partyView, 0, len(parties))
	consented := 0
	for _, p := range parties {
		v := partyView{
			Order: p.OrderIdx, Email: p.Email, Name: p.Name,
			Status: string(p.Status), ConsentAt: p.ConsentAt,
			LinkExpiresAt: p.TokenExpires,
		}
		if c, ok := byParty[p.ID]; ok {
			v.SignatureText = c.SignatureText
		}
		if p.Status == signstore.PartyConsented {
			consented++
		}
		views = append(views, v)
	}

	revs := make([]revisionView, 0, len(revisions))
	for _, rev := range revisions {
		revs = append(revs, revisionView{
			ID: rev.ID, Kind: rev.Kind, SHA256: rev.SHA256,
			PrevID: rev.PrevID, Size: rev.Size, CreatedAt: rev.CreatedAt,
			PartyID: rev.PartyID, CertSerial: rev.CertSerial,
		})
	}
	evs := make([]eventView, 0, len(events))
	for _, e := range events {
		evs = append(evs, eventView{
			Kind: e.Kind, Actor: e.Actor, CreatedAt: e.CreatedAt, Payload: e.Payload,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":           env.ID,
		"title":        env.Title,
		"status":       string(env.Status),
		"expires_at":   env.ExpiresAt,
		"serial":       env.Serial,
		"document_sha": env.CurrentSHA,
		"parties":      views,
		"consented":    consented,
		"total":        len(views),
		"revisions":    revs,
		"events":       evs,
		"request":      requestID(r.Context()),
	})
}

// handleGetDocument streams the current PDF of an envelope. The body is the
// stored bytes, so the hash of what is sent is exactly envelopes.current_sha;
// the header X-Content-Sha256 lets a client check that without re-hashing the
// envelope state. A client may only download its own envelopes.
func (s *server) handleGetDocument(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	env, err := s.store.GetEnvelope(r.Context(), id)
	if err == signstore.ErrNotFound {
		writeProblem(w, http.StatusNotFound, "not_found", "no envelope with this id", "")
		return
	}
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "the read failed", "")
		return
	}
	if !s.ownsEnvelope(w, r, env) {
		return
	}
	// The kind comes from the revision row, so the filename says what the
	// bytes are: "certified" while the document is collecting signatures,
	// "signed" once every party has signed. A filename that matches the
	// content is what makes a download identifiable in a filing system.
	kind := "document"
	if rev, err := s.store.GetRevisionOfEnvelope(r.Context(), env.ID, env.CurrentSHA); err == nil {
		kind = rev.Kind
	}
	s.streamPDF(w, r, env.Title, kind, env.CurrentSHA)
}

// handleGetRevision streams one revision of an envelope. The revision must
// belong to the envelope in the path: a revision id from another envelope is
// a 404, not a leak of someone else's document. A client may only view its
// own envelopes' revisions.
func (s *server) handleGetRevision(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rev, err := s.store.GetRevision(r.Context(), r.PathValue("rid"))
	if err == signstore.ErrNotFound {
		writeProblem(w, http.StatusNotFound, "not_found", "no revision with this id", "")
		return
	}
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "the read failed", "")
		return
	}
	if rev.EnvelopeID != id {
		writeProblem(w, http.StatusNotFound, "not_found",
			"the revision does not belong to this envelope", "")
		return
	}
	// A client may only view revisions of envelopes it created. Admins skip the filter.
	claims := signauth.ClaimsFrom(r.Context())
	if claims != nil && claims.Role == signauth.RoleClient {
		env, err := s.store.GetEnvelope(r.Context(), id)
		if err != nil {
			writeProblem(w, http.StatusNotFound, "not_found", "no envelope with this id", "")
			return
		}
		if env.CreatedBySubject != claims.Subject {
			writeProblem(w, http.StatusNotFound, "not_found", "no revision with this id", "")
			return
		}
	}
	s.streamPDF(w, r, envTitleOf(r.Context(), s, id), rev.Kind, rev.SHA256)
}

func envTitleOf(ctx context.Context, s *server, id string) string {
	env, err := s.store.GetEnvelope(ctx, id)
	if err != nil {
		return "envelope"
	}
	return env.Title
}

// streamPDF writes a stored PDF as an attachment. A PDF that the store does
// not have is a 410: the row is in the database, the file is not, and that is
// a state the operator needs to see rather than a generic 500.
func (s *server) streamPDF(w http.ResponseWriter, r *http.Request, title, kind, sha string) {
	if sha == "" {
		writeProblem(w, http.StatusNotFound, "no_document",
			"the envelope has no document in this state", "")
		return
	}
	data, err := s.store.GetPDF(sha)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			writeProblem(w, http.StatusGone, "missing_file",
				"the stored file is missing from the storage directory",
				"check storage_dir, and restore it from backup")
			return
		}
		s.logJSON(slog.LevelError, "document read", "sha", sha, "error", err,
			"request", requestID(r.Context()))
		writeProblem(w, http.StatusInternalServerError, "internal", "the document read failed", "")
		return
	}

	h := w.Header()
	h.Set("Content-Type", "application/pdf")
	h.Set("Content-Length", strconv.Itoa(len(data)))
	h.Set("Content-Disposition", `attachment; filename="`+DownloadName(title, kind)+`"`)
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Sha256", sha)
	if _, err := w.Write(data); err != nil {
		s.logJSON(slog.LevelWarn, "document write", "sha", sha, "error", err,
			"request", requestID(r.Context()))
	}
	s.logJSON(slog.LevelInfo, "document sent", "sha", sha, "bytes", len(data),
		"request", requestID(r.Context()))
}

// DownloadName is the filename of an attachment: a slug of the title plus the
// revision kind. A filename that carries the title is what makes a downloaded
// file recognisable in a filing system.
func DownloadName(title, kind string) string {
	slug := slugify(title)
	if kind == "" {
		kind = "document"
	}
	return slug + "-" + slugify(kind) + ".pdf"
}

func slugify(s string) string {
	out := make([]rune, 0, len(s))
	prev := '-'
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			out = append(out, r)
			prev = r
		case r == '-' || r == '_':
			if prev != '-' {
				out = append(out, '-')
				prev = '-'
			}
		default:
			if prev != '-' {
				out = append(out, '-')
				prev = '-'
			}
		}
	}
	if len(out) == 0 {
		return "envelope"
	}
	if len(out) > 60 {
		out = out[:60]
	}
	for len(out) > 0 && out[len(out)-1] == '-' {
		out = out[:len(out)-1]
	}
	return string(out)
}

// ---------------- small helpers ----------------

// writeField is the 400 answer for one form field. The code names the field,
// so a client can map the failure to the input it sent.
func writeField(w http.ResponseWriter, field, msg, hint string) {
	writeProblem(w, http.StatusBadRequest, "invalid_"+field, msg, hint)
}

// linkTTL parses expires_in. The accepted forms are a Go duration ("48h",
// "24h30m") or a number of hours, so a shell command and a JSON form agree.
func linkTTL(cfg *Config, raw string) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return cfg.LinkTTL
	}
	if n, err := strconv.Atoi(raw); n > 0 && err == nil {
		return time.Duration(n) * time.Hour
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return cfg.LinkTTL
	}
	return d
}

// The views of the API answers. They are separate structs so the JSON order
// is stable and the internal model does not travel to the client.
type partyView struct {
	Order         int    `json:"order"`
	Email         string `json:"email"`
	Name          string `json:"name"`
	Status        string `json:"status"`
	ConsentAt     string `json:"consent_at,omitempty"`
	SignatureText string `json:"signature_text,omitempty"`
	LinkExpiresAt string `json:"link_expires_at"`
}

type revisionView struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	SHA256     string `json:"sha256"`
	PrevID     string `json:"prev_id,omitempty"`
	Size       int64  `json:"size"`
	CreatedAt  string `json:"created_at"`
	PartyID    string `json:"party_id,omitempty"`
	CertSerial string `json:"cert_serial,omitempty"`
}

type eventView struct {
	Kind      string `json:"kind"`
	Actor     string `json:"actor"`
	CreatedAt string `json:"created_at"`
	Payload   string `json:"payload,omitempty"`
}

var _ = fmt.Sprintf

// ---------------- send ----------------

// handleSendEnvelope answers POST /api/v1/envelopes/{id}/send. Send is a state
// transition (Ready -> Sent): it stamps each party token, enqueues the
// invitations, and moves the envelope to Sent. The tokens are returned so the
// operator can read them once, at the moment the links are created. A send on
// an envelope that is not ready is 409; a send that finds the envelope
// missing is 404. A client may only send envelopes it created; an admin can
// send any.
func (s *server) handleSendEnvelope(w http.ResponseWriter, r *http.Request) {
	claims := signauth.ClaimsFrom(r.Context())
	actor := "unknown"
	if claims != nil {
		actor = claims.Subject
	}

	id := r.PathValue("id")
	if id == "" {
		writeProblem(w, http.StatusBadRequest, "invalid_id", "the envelope id is required",
			"a 32 character hex id, from the create response")
		return
	}
	if s.store == nil {
		writeProblem(w, http.StatusServiceUnavailable, "store_unavailable",
			"this node has no store", "start with a storage directory")
		return
	}

	// The envelope is read and its ownership checked before anything happens to
	// it. Send queues a message per party and moves the status, so a client
	// that is not allowed to touch this envelope must not be able to mail its
	// parties as a side effect of being refused — which is what happens when
	// the send runs first and the filter is applied afterwards.
	env, err := s.store.GetEnvelope(r.Context(), id)
	if err == signstore.ErrNotFound {
		writeProblem(w, http.StatusNotFound, "not_found", "no envelope with this id", "")
		return
	}
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "the send failed", "")
		return
	}
	if !s.ownsEnvelope(w, r, env) {
		return
	}

	links, err := s.flowDeps().Send(r.Context(), id, actor, time.Now())
	if err != nil {
		var v *signflow.ErrValidation
		if signflow.AsValidation(err, &v) {
			writeProblem(w, http.StatusBadRequest, "invalid_"+v.Field, v.Error(), v.Hint)
			return
		}
		if err == signstore.ErrNotFound {
			writeProblem(w, http.StatusNotFound, "not_found", "no envelope with this id", "")
			return
		}
		if signflow.IsConflict(err) {
			writeProblem(w, http.StatusConflict, "state_conflict", err.Error(),
				"only a ready envelope can be sent")
			return
		}
		s.logJSON(slog.LevelError, "send failed", "envelope", id, "actor", actor,
			"error", err, "request", requestID(r.Context()))
		writeProblem(w, http.StatusInternalServerError, "internal", "the send failed", "")
		return
	}

	// The answer describes the envelope as it now is, so it is read again
	// rather than echoing the pre-send copy the gate above used. A client has
	// to see the status it just caused, not the one it started from.
	if sent, err := s.store.GetEnvelope(r.Context(), id); err == nil {
		env = sent
	}

	s.logJSON(slog.LevelInfo, "envelope sent", "envelope", id, "actor", actor,
		"parties", len(links), "request", requestID(r.Context()))

	writeJSON(w, http.StatusOK, map[string]any{
		"envelope": envelopeViewOf(env),
		"links":    links,
		"request":  requestID(r.Context()),
	})
}
