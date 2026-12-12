package store

import (
	"encoding/json"
	"slices"
	"testing"
)

// Gaps stored before they had a short form are plain strings: they are
// still read, as both short form and detail.
func TestGapUnmarshal(t *testing.T) {
	var gaps []Gap
	if err := json.Unmarshal([]byte(`["no snapshot received yet", {"short": "Not scanned yet", "detail": "no snapshot received yet"}]`), &gaps); err != nil {
		t.Fatal(err)
	}
	want := []Gap{{Short: "no snapshot received yet", Detail: "no snapshot received yet"}, {Short: "Not scanned yet", Detail: "no snapshot received yet"}}
	if !slices.Equal(gaps, want) {
		t.Errorf("%+v", gaps)
	}
	if err := json.Unmarshal([]byte(`[42]`), &gaps); err == nil {
		t.Error("a number is not a gap")
	}
}
