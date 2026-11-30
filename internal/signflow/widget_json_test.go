package signflow

import (
	"encoding/json"
	"testing"
)

// The wire format, not the Go field names.
//
// The CLI and the admin form build the widget object with lowercase keys
// ("field", "page", "x", "y", "w", "h") and the server decodes that straight
// into Widget, which carries no json tags. Go matches field names
// case-insensitively, so the binding works - but it works by accident of the
// decoder rather than by anything written down, and nothing else in this
// package would notice if a field were renamed and the keys stopped matching.
// A create that silently dropped the size would stamp the default box and
// report success, which is exactly the bug this change is about.
func TestWidgetJSONKeysBindToTheStruct(t *testing.T) {
	var w Widget
	if err := json.Unmarshal([]byte(`{"field":"SigClient","page":2,"x":72,"y":648,"w":260,"h":100}`), &w); err != nil {
		t.Fatalf("decode: %v", err)
	}
	want := Widget{Field: "SigClient", Page: 2, X: 72, Y: 648, W: 260, H: 100}
	if w != want {
		t.Fatalf("widget decoded as %+v, want %+v", w, want)
	}

	// The shape every request before this field existed sends: no size at all.
	// Absent keys must leave 0, which means "the service decides" - a decoder
	// that instead errored or defaulted would change every existing create.
	var legacy Widget
	if err := json.Unmarshal([]byte(`{"page":1,"x":60,"y":60}`), &legacy); err != nil {
		t.Fatalf("decode a pre-size request: %v", err)
	}
	if legacy.W != 0 || legacy.H != 0 {
		t.Errorf("a request that names no size decoded W=%v H=%v, want both 0", legacy.W, legacy.H)
	}

	// A size the caller explicitly zeroes is the same as omitting it, and must
	// not be turned into something else on the way through.
	var zeroed Widget
	if err := json.Unmarshal([]byte(`{"page":1,"w":0,"h":0}`), &zeroed); err != nil {
		t.Fatalf("decode explicit zeros: %v", err)
	}
	if zeroed.W != 0 || zeroed.H != 0 {
		t.Errorf("explicit zero size decoded as %v x %v, want 0 x 0", zeroed.W, zeroed.H)
	}

	// Marshalling is what the envelope detail view and the spec round trip use.
	// A key the server reads has to come back out with the same name, or the
	// size survives creation and is then lost on the way to the batch runner.
	b, err := json.Marshal(Widget{Page: 1, X: 60, Y: 60, W: 260, H: 100})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var back Widget
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("decode what we encoded (%s): %v", b, err)
	}
	if back.W != 260 || back.H != 100 {
		t.Errorf("size did not survive encode/decode (%s): %+v", b, back)
	}
}
