package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
)

// encodeAtOnce is how provenum-collect wrote snapshots before streaming;
// writeSnapshot must produce the same bytes.
func encodeAtOnce(t *testing.T, snap *model.Snapshot, pretty bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if pretty {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(snap); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func assertSameAsEncoder(t *testing.T, snap *model.Snapshot) {
	t.Helper()
	for _, pretty := range []bool{false, true} {
		var got bytes.Buffer
		if err := writeSnapshot(&got, snap, pretty); err != nil {
			t.Fatalf("pretty=%v: %v", pretty, err)
		}
		want := encodeAtOnce(t, snap, pretty)
		if !bytes.Equal(got.Bytes(), want) {
			t.Errorf("pretty=%v: streamed output differs from encoding/json\n got: %.600s\nwant: %.600s", pretty, got.Bytes(), want)
		}
	}
}

// fill sets every field reachable from v to a non-zero value: two elements
// per slice, strings with characters encoding/json escapes or keeps.
func fill(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem())
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			v.Set(reflect.ValueOf(time.Date(2026, 12, 5, 15, 4, 5, 123456789, time.UTC)))
			return
		}
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fill(v.Field(i))
			}
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := range 2 {
			fill(v.Index(i))
		}
	case reflect.String:
		v.SetString("a<b>&c \"q\" ü\t ")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(42)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(42)
	default:
		panic("fill: unhandled kind " + v.Kind().String() + " in the snapshot model; extend fill")
	}
}

func TestWriteSnapshotMatchesEncoder(t *testing.T) {
	var full model.Snapshot
	fill(reflect.ValueOf(&full).Elem())
	// Every top-level field must take part, or a new field could be written wrongly unnoticed.
	fv := reflect.ValueOf(full)
	for i := range fv.NumField() {
		if fv.Field(i).IsZero() {
			t.Fatalf("field %s not filled", fv.Type().Field(i).Name)
		}
	}

	// Empty lists mean "collector ok, found nothing" and must stay; nil lists are omitted.
	empty := model.Snapshot{Schema: 1, Packages: []model.Package{}, Units: []model.Unit{}, Containers: nil}

	cases := map[string]*model.Snapshot{
		"zero":        {},
		"schema only": {Schema: 1},
		"full":        &full,
		"empty lists": &empty,
	}
	for name, snap := range cases {
		t.Run(name, func(t *testing.T) { assertSameAsEncoder(t, snap) })
	}
}

func TestWriteSnapshotOfFixtureRoot(t *testing.T) {
	// A real snapshot (133 packages, apt lists, collector errors) read back
	// into the model and written both ways.
	proc := t.TempDir()
	out, _ := execute(t, 0,
		"--root", "../../testdata/rootfs/debian-12",
		"--proc", proc,
		"--docker-socket", proc+"/none.sock",
		"--podman-socket", proc+"/none.sock",
		"--timeout", "30s")
	var snap model.Snapshot
	if err := json.Unmarshal([]byte(out), &snap); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal([]byte(out), encodeAtOnce(t, &snap, false)) {
		t.Fatal("output of provenum-collect differs from encoding/json")
	}
	assertSameAsEncoder(t, &snap)
}

type failingWriter struct{ after int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.after <= 0 {
		return 0, errors.New("pipe closed")
	}
	w.after--
	return len(p), nil
}

func TestWriteSnapshotReportsWriteErrors(t *testing.T) {
	var full model.Snapshot
	fill(reflect.ValueOf(&full).Elem())
	// Large enough to overflow the 64 KiB buffer, so the error comes from a write, not only Flush.
	full.Packages = make([]model.Package, 5000)
	for i := range full.Packages {
		full.Packages[i] = full.Packages[0]
		full.Packages[i].Name = "package-with-a-long-name"
	}
	for _, after := range []int{0, 1} {
		if err := writeSnapshot(&failingWriter{after: after}, &full, false); err == nil {
			t.Errorf("after %d writes: no error", after)
		}
	}
}

// isEmpty must follow encoding/json's omitempty rule for every kind, also
// those the snapshot does not use with omitempty today.
func TestIsEmptyFollowsOmitempty(t *testing.T) {
	var nilPtr *int
	one := 1
	values := []any{
		"", "x", []int(nil), []int{}, []int{1}, map[string]int{}, map[string]int{"a": 1}, [0]int{}, [1]int{},
		0, 1, int8(0), uint(0), uint(3), 0.0, 1.5, false, true, nilPtr, &one, struct{}{}, time.Time{},
	}
	for _, v := range values {
		// Through a typed field: wrap the value in a struct of its own type.
		typ := reflect.StructOf([]reflect.StructField{{
			Name: "V", Type: reflect.TypeOf(v), Tag: `json:"v,omitempty"`,
		}})
		s := reflect.New(typ).Elem()
		s.Field(0).Set(reflect.ValueOf(v))
		b, err := json.Marshal(s.Interface())
		if err != nil {
			t.Fatal(err)
		}
		wantEmpty := string(b) == "{}"
		if got := isEmpty(reflect.ValueOf(v)); got != wantEmpty {
			t.Errorf("isEmpty(%T %v) = %v, encoding/json omits: %v", v, v, got, wantEmpty)
		}
	}
}
