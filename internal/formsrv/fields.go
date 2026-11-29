package formsrv

import "strings"

import "github.com/sunshine69/pdf-go/internal/schema"

// fieldsOf flattens the schema fields into the shape the browser renders.
//
// Choices is the list of values a fill may send for a choice/combo field, and
// States the appearance keys that toggle a checkbox or radio. Both come
// straight from the PDF, so the form controls the workbench builds are the ones
// the document actually accepts — a select whose options were guessed is a
// preview that fails validation at create time.
func fieldsOf(sch schema.FormSchema) []Field {
	out := make([]Field, 0, len(sch.Fields))
	for _, f := range sch.Fields {
		v := Field{
			Name:      f.Name,
			Type:      f.Type,
			Value:     f.Value,
			Flags:     f.Flags,
			Required:  f.HasFlag("required"),
			ReadOnly:  f.HasFlag("readonly"),
			Multi:     f.HasFlag("multiline"),
			MaxLen:    f.MaxLen,
			Choices:   f.Options,
			States:    f.States,
			Values:    f.Values,
			Group:     groupOf(f.Name),
			Page:      f.Page,
			HasWidget: f.HasWidget,
		}
		if len(f.Rect) == 4 {
			v.X, v.Y, v.W, v.H = f.Rect[0], f.Rect[1], f.Rect[2]-f.Rect[0], f.Rect[3]-f.Rect[1]
		}
		out = append(out, v)
	}
	return out
}

// groupOf is the field a value for this name must be sent under. Radios are
// kids of a group, and the PDF is told the group's name; a name with no dot is
// its own group. The schema keeps no parent link, so the qualified name is the
// only source of this.
func groupOf(name string) string {
	if dot := strings.LastIndex(name, "."); dot > 0 {
		return name[:dot]
	}
	return ""
}
