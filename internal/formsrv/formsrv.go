// Package formsrv is the form-workbench side of the signing service: the part
// of a template that exists before any envelope does.
//
// It is deliberately thin. The extraction is internal/pdf.Extract and the
// filling is internal/signfill — both already drive the CLI — so this package
// only adds what the HTTP layer needs that they do not provide:
//
//   - an in-memory fill, because the workbench preview has no output path and
//     an upload has no file on disk;
//   - a page count, because a paint needs a page number and the schema has
//     none;
//   - a field view that keeps the PDF field flags, so a browser can tell a
//     checkbox from a text field without parsing the flags itself.
//
// Every function here is pure: no store, no clock, no mail.
package formsrv

import (
	"bytes"
	"fmt"

	"github.com/sunshine69/pdf-go/internal/pdf"
	"github.com/sunshine69/pdf-go/internal/report"
	"github.com/sunshine69/pdf-go/internal/schema"
	"github.com/sunshine69/pdf-go/internal/signfill"
)

// MaxTemplateBytes is the ceiling on an uploaded template. signflow keeps its
// own, tighter ceiling for a document that is going to be certified and sent;
// this one only has to survive an extract and a preview, so it is a transport
// limit rather than a policy limit.
const MaxTemplateBytes = 20 << 20

// Field is one form field as the browser sees it. It is schema.Field plus the
// widget geometry flattened into scalar fields, so a form control can be
// placed without the client re-reading a Rect array.
type Field struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Value    string   `json:"value,omitempty"`
	Flags    []string `json:"flags,omitempty"`
	Required bool     `json:"required"`
	ReadOnly bool     `json:"readOnly"`
	Multi    bool     `json:"multiline"`
	MaxLen   int      `json:"maxLen,omitempty"`
	Choices  []string `json:"choices,omitempty"`
	Values   []string `json:"values,omitempty"`
	States   []string `json:"states,omitempty"`
	// Group is the field a radio kid's value must be sent under. A kid named
	// "radio.a" is filled by "radio"; sending the kid's own name applies
	// nothing and the preview shows an empty group.
	Group     string  `json:"group,omitempty"`
	Page      int     `json:"page,omitempty"`
	X         float64 `json:"x,omitempty"`
	Y         float64 `json:"y,omitempty"`
	W         float64 `json:"w,omitempty"`
	H         float64 `json:"h,omitempty"`
	HasWidget bool    `json:"hasWidget"`
}

// Extraction is the answer to "what can be filled in this document?".
type Extraction struct {
	Schema    schema.FormSchema `json:"schema"`
	Fields    []Field           `json:"fields"`
	Pages     int               `json:"pages"`
	Fieldless bool              `json:"fieldless"`
}

// Preview is the answer to "what does the document look like after the fill?".
type Preview struct {
	PDF    []byte            `json:"pdf"`
	Filled schema.FormSchema `json:"schema"`
	Report report.FillReport `json:"report"`
	Pages  int               `json:"pages"`
}

// Extract reads an uploaded template and lists its fields. data is refused
// here rather than by the caller: every entry point to this package is an
// upload, and a document that is not a PDF must not reach the parser.
func Extract(data []byte) (Extraction, error) {
	var out Extraction

	if !IsPDF(data) {
		return out, fmt.Errorf("the upload is not a PDF file")
	}
	if len(data) > MaxTemplateBytes {
		return out, fmt.Errorf("the PDF is %d bytes, over the %d byte limit", len(data), MaxTemplateBytes)
	}

	sch, err := extractBytes(data)
	if err != nil {
		return out, err
	}

	pages, err := pdf.PageCount(data)
	if err != nil {
		return out, err
	}

	out.Schema = sch
	out.Fields = fieldsOf(sch)
	out.Pages = pages
	// A PDF with no AcroForm at all is a valid document and a valid answer:
	// zero fields. Flagging it separately is what turns "nothing to fill" into
	// a message the operator can act on, instead of an empty table that looks
	// like a bug in the extraction.
	out.Fieldless = len(sch.Fields) == 0
	return out, nil
}

// Fill applies a specification to an uploaded template and returns the result
// in memory. The browser shows the output of a fill rather than guessing from
// the values it sent, so the preview is the same code the envelope create uses
// — an unresolvable field name fails here exactly as it fails at create.
func Fill(data []byte, spec schema.FillSpec) (Preview, error) {
	var out Preview

	if !IsPDF(data) {
		return out, fmt.Errorf("the upload is not a PDF file")
	}
	if len(data) > MaxTemplateBytes {
		return out, fmt.Errorf("the PDF is %d bytes, over the %d byte limit", len(data), MaxTemplateBytes)
	}
	if len(spec.Values) == 0 && len(spec.Logos) == 0 && len(spec.Paints) == 0 {
		return out, fmt.Errorf("the fill has no values, logos, or paints")
	}

	sch, err := extractBytes(data)
	if err != nil {
		return out, err
	}
	if err := signfill.Validate(sch, spec); err != nil {
		return out, err
	}

	rep, filled, err := signfill.Fill(data, spec, signfill.Options{Strict: true, Path: "upload"})
	if err != nil {
		return out, err
	}

	out.PDF = filled
	out.Report = rep
	out.Pages, err = pdf.PageCount(filled)
	if err != nil {
		return out, err
	}
	out.Filled, err = extractBytes(filled)
	if err != nil {
		return out, err
	}
	return out, nil
}

// IsPDF reports whether a buffer starts with the PDF header. The first six
// bytes are checked rather than the four of the magic alone, so a file that is
// "%PDF" and nothing else is refused the same way create refuses it.
func IsPDF(data []byte) bool {
	return bytes.HasPrefix(data, []byte("%PDF-1"))
}

// extractBytes parses a schema from memory. pdf.Extract takes a path and the
// CLI passes a path; the service holds bytes, so every call here goes to
// pdf.ExtractBytes, which is the same extraction over a buffer.
func extractBytes(data []byte) (schema.FormSchema, error) {
	return pdf.ExtractBytes(data, "")
}
