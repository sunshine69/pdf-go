package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/sunshine69/pdf-go/internal/formsrv"
	"github.com/sunshine69/pdf-go/internal/schema"
)

// The form workbench: the document before the envelope.
//
// Create needs a fill specification, and until now the only way to get one was
// to run the CLI's `extract` outside the service. These endpoints move that
// step inside the browser: upload a template, get its fields back, fill them
// in, preview the result, and hand the specification to create.
//
// They are read-shaped but not free: both parse a PDF and the preview also
// fills one. Neither writes anything — no envelope row, no store write, no
// mail — which is why they ride envelope:read and not envelope:write.

// templatePart reads the uploaded PDF from a multipart form.
//
// The body is capped by http.MaxBytesReader through the limiter chain before
// the handler runs, so ReadAll here cannot grow past maxUpload; the Size check
// is the earlier answer for a part the form had to buffer to disk.
func (s *server) templatePart(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	if err := r.ParseMultipartForm(maxUpload); err != nil {
		writeProblem(w, http.StatusBadRequest, "body", "the form could not be read",
			`multipart/form-data with a "template" file part`)
		return nil, false
	}
	defer r.MultipartForm.RemoveAll()

	part, header, err := r.FormFile("template")
	if err != nil {
		writeField(w, "template", "required", "upload the PDF as the template field")
		return nil, false
	}
	defer part.Close()

	if header.Size > maxUpload {
		writeField(w, "template", "too large",
			"a PDF of at most "+strconv.Itoa(maxUpload/(1<<20))+" MB")
		return nil, false
	}

	data, err := io.ReadAll(part)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "body", "the template could not be read", "")
		return nil, false
	}
	if len(data) == 0 {
		writeField(w, "template", "empty", "the uploaded file has no bytes")
		return nil, false
	}
	return data, true
}

// readFill decodes the fill specification from the spec form field.
//
// Two shapes are accepted, because the workbench speaks to two consumers with
// one document: create wants {"fill":{...}, "widget":{...}} and the CLI, and the
// round trip through extract, want the bare fill JSON. The hint names both.
func readFill(w http.ResponseWriter, r *http.Request) (schema.FillSpec, bool) {
	spec := r.FormValue("spec")
	if spec == "" {
		writeField(w, "spec", "required",
			`{"fill":{"values":{"field":"text"}}} or {"values":{"field":"text"}}`)
		return schema.FillSpec{}, false
	}

	// The wrapper is tried first; a document with nothing under "fill" is read
	// as the bare fill JSON. Whichever shape the caller sent, the bytes that
	// reach the strict fill are the same ones create would pass.
	var doc struct {
		Fill schema.FillSpec `json:"fill"`
	}
	if err := json.Unmarshal([]byte(spec), &doc); err != nil {
		writeField(w, "spec", "not JSON: "+err.Error(),
			`{"fill":{"values":{"field":"text"}}} or {"values":{"field":"text"}}`)
		return schema.FillSpec{}, false
	}
	fill := doc.Fill
	if len(fill.Values) == 0 && len(fill.Logos) == 0 && len(fill.Paints) == 0 {
		bare, err := schema.ParseFillSpec([]byte(spec))
		if err != nil {
			writeField(w, "spec", "not JSON: "+err.Error(),
				`{"fill":{"values":{"field":"text"}}} or {"values":{"field":"text"}}`)
			return schema.FillSpec{}, false
		}
		fill = bare
	}
	return fill, true
}

// handleFormExtract answers "what fields does this document have?".
func (s *server) handleFormExtract(w http.ResponseWriter, r *http.Request) {
	data, ok := s.templatePart(w, r)
	if !ok {
		return
	}

	ex, err := formsrv.Extract(data)
	if err != nil {
		// A file that is not a PDF is a caller error, not a server fault: the
		// same answer create gives for magic bytes, naming the field.
		writeField(w, "template", err.Error(), "a PDF file, with or without form fields")
		s.logJSON(slog.LevelWarn, "form extract refused", "actor", actor(r), "bytes", len(data))
		return
	}

	s.logJSON(slog.LevelInfo, "form extracted", "actor", actor(r),
		"bytes", len(data), "fields", ex.Schema.FieldCount, "pages", ex.Pages,
		"request", requestID(r.Context()))

	writeJSON(w, http.StatusOK, map[string]any{
		"schema": ex.Schema,
		"fields": ex.Fields,
		"pages":  ex.Pages,
		// A PDF with no AcroForm is a valid document and a valid answer. Saying
		// so is what turns an empty table into a message the operator can act
		// on, instead of a bug in the extraction.
		"fieldless": ex.Fieldless,
		"warnings":  ex.Schema.Warnings,
		"filename":  r.FormValue("filename"),
		"request":   requestID(r.Context()),
	})
}

// writeFill is the shared body of preview and report: the fill runs in strict
// mode, the same mode create uses, so a specification that previews is a
// specification that will create.
func (s *server) writeFill(w http.ResponseWriter, r *http.Request, data []byte, fill schema.FillSpec, asPDF bool) {
	prev, err := formsrv.Fill(data, fill)
	if err != nil {
		// The fill rejected the specification: an unknown field name, a value a
		// checkbox cannot take. Caller data, so a 400 blamed on spec.fill — the
		// same field create blames for the same document, which is what makes
		// the preview worth running before a create.
		writeField(w, "spec.fill", strings.TrimPrefix(err.Error(), "signfill: "),
			"run extract on the template and use its field names")
		s.logJSON(slog.LevelWarn, "form fill refused", "actor", actor(r), "bytes", len(data))
		return
	}

	s.logJSON(slog.LevelInfo, "form filled", "actor", actor(r),
		"bytes", len(data), "applied", len(prev.Report.Applied),
		"pages", prev.Pages, "request", requestID(r.Context()))

	if asPDF {
		// Raw bytes, not base64: the preview is an iframe, and a JSON-wrapped
		// document costs a third more than the document itself.
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `inline; filename="preview.pdf"`)
		w.Header().Set("X-Form-Applied", strconv.Itoa(len(prev.Report.Applied)))
		w.Header().Set("X-Form-Pages", strconv.Itoa(prev.Pages))
		w.Write(prev.PDF)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"report":  prev.Report,
		"filled":  prev.Filled,
		"pages":   prev.Pages,
		"bytes":   len(prev.PDF),
		"request": requestID(r.Context()),
	})
}

// handleFormPreview answers "what does the document look like filled this
// way?" with the filled PDF itself.
func (s *server) handleFormPreview(w http.ResponseWriter, r *http.Request) {
	data, ok := s.templatePart(w, r)
	if !ok {
		return
	}
	fill, ok := readFill(w, r)
	if !ok {
		return
	}
	s.writeFill(w, r, data, fill, true)
}

// handleFormReport is the JSON of the same fill: what was applied, what was
// skipped and why. The preview shows the document; this shows the decisions.
func (s *server) handleFormReport(w http.ResponseWriter, r *http.Request) {
	data, ok := s.templatePart(w, r)
	if !ok {
		return
	}
	fill, ok := readFill(w, r)
	if !ok {
		return
	}
	s.writeFill(w, r, data, fill, false)
}
