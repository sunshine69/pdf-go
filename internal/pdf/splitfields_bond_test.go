package pdf

import (
	"bytes"
	"os"
	"testing"

	"github.com/benoitkugler/pdf/reader"
)

// Against the document that reported the bug, not a fixture built to agree with
// the code that fixes it. Skips when the file is not on this machine.
//
// The fixture in splitfields_test.go was written from a reading of the spec; this
// one is the real RTA form, and it disagreed in two ways worth keeping. It has
// three pages, not two. And only six of its ninety-six fields are shared — the
// rest are already page-distinct, so a splitter that renamed everything with a
// page number would rewrite a form the operator already understood.
func TestSplitSharedBytesOnTheRealBondForm(t *testing.T) {
	const path = "/home/stevek/Downloads/Form-2-Bond-lodgement.pdf"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("real fixture not present: %v", err)
	}
	before, err := ExtractBytes(raw, "")
	if err != nil {
		t.Fatalf("the real form does not extract: %v", err)
	}
	out, renames, err := SplitSharedBytes(raw)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	after, err := ExtractBytes(out, "")
	if err != nil {
		t.Fatalf("the split form does not extract: %v", err)
	}
	t.Logf("fields %d -> %d, renames %d", len(before.Fields), len(after.Fields), len(renames))
	seen := map[string]int{}
	for _, f := range after.Fields {
		seen[f.Name]++
	}
	dups := 0
	for n, c := range seen {
		if c > 1 {
			dups++
			t.Errorf("%q still has %d widgets", n, c)
		}
	}
	if dups != 0 {
		t.Fatalf("%d names still shared", dups)
	}
	for _, r := range renames {
		t.Logf("  %q -> %q (page %d)", r.From, r.To, r.Page)
	}
	if n, err := PageCount(out); err != nil || n < 2 {
		t.Fatalf("pages after split: %d (%v)", n, err)
	}

	// The fill is the whole point: two values, two boxes. If the two copies were
	// still one field, the strict fill would reject "…p2" as an unknown name.
	vals := map[string]any{}
	for _, f := range after.Fields {
		if f.Type != "text" {
			continue
		}
		vals[f.Name] = "x-" + f.Name
		if len(vals) > 40 {
			break
		}
	}
	doc, _, err := reader.ParsePDFReader(bytes.NewReader(out), reader.Options{})
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	doc.Catalog.Pages.Flatten()
	applied, _, err := FillDoc(&doc, after.Fields, vals, false)
	if err != nil {
		t.Fatalf("fill of the split form: %v", err)
	}
	if len(applied) < 2 {
		t.Fatalf("a split form should accept a value per page, applied %d of %d", len(applied), len(vals))
	}
}
