package pdf

import (
	"path/filepath"
	"testing"

	"github.com/sunshine69/pdf-go/internal/schema"
)

// TestExtractRadioGroupStates pins the marks a radio group reports.
//
// A radio group keeps its widgets as child field nodes, and each child carries
// one mark's appearance stream. Reading only the group's own widgets therefore
// sees the first mark and nothing else: sample2.pdf's Group11 reported
// ["Choice1","Off"] for a group of four, and the fill's check against States
// called Choice2, Choice3 and Choice4 "not one of the check marks defined by
// the document" while the document itself accepts every one of them. A warning
// that fires on correct data trains the operator to ignore warnings.
func TestExtractRadioGroupStates(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "sample2.pdf")
	sch, err := Extract(path, "")
	if err != nil {
		t.Fatalf("extract: %v", err)
	}

	var group *schema.Field
	for i, f := range sch.Fields {
		if f.Name == "Group11" {
			group = &sch.Fields[i]
			break
		}
	}
	if group == nil {
		t.Fatal("sample2.pdf has no Group11")
	}
	if group.Type != schema.TypeRadio {
		t.Fatalf("Group11 is %q, want radio", group.Type)
	}

	want := []string{"Choice1", "Choice2", "Choice3", "Choice4", "Off"}
	if len(group.States) != len(want) {
		t.Fatalf("Group11 states = %v, want %v", group.States, want)
	}
	for i := range want {
		if group.States[i] != want[i] {
			t.Fatalf("Group11 states = %v, want %v", group.States, want)
		}
	}

	// Every one of those marks has to pass the fill's own check, and a mark that
	// is not in the list has to keep failing: widening the list is only correct
	// if it is still a list. fitNote is that check, the same one the fill runs
	// before it writes a value.
	for _, state := range want {
		if msg := fitNote(*group, state); msg != "" {
			t.Errorf("state %q rejected: %s", state, msg)
		}
	}
	if msg := fitNote(*group, "Choice5"); msg == "" {
		t.Errorf("Choice5 accepted for a group that defines %v — the check is gone", want)
	}
}
