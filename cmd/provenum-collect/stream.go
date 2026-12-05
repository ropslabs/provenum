package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"

	"github.com/ropslabs/provenum/internal/model"
)

// writeSnapshot writes snap as JSON, byte for byte what an encoding/json
// Encoder with SetEscapeHTML(false) (and SetIndent("", "  ") if pretty)
// writes, but without holding the whole document in memory: top-level
// fields are encoded one at a time, and list fields one element at a time.
// encoding/json builds the complete output in a buffer before it writes;
// with 120 containers that buffer raised the peak RSS by about 20 % over
// runtime.max_rss_kb (M2 acceptance, docs/benchmarks.md).
func writeSnapshot(w io.Writer, snap *model.Snapshot, pretty bool) error {
	bw := bufio.NewWriterSize(w, 64<<10)
	sw := &snapshotWriter{w: bw, pretty: pretty}
	sw.enc = json.NewEncoder(&sw.buf)
	sw.enc.SetEscapeHTML(false)

	v := reflect.ValueOf(snap).Elem()
	t := v.Type()
	sw.write("{")
	first := true
	for i := range t.NumField() {
		f := t.Field(i)
		key, omitEmpty, omitZero, ok := jsonField(f)
		if !ok {
			continue
		}
		fv := v.Field(i)
		if (omitEmpty && isEmpty(fv)) || (omitZero && fv.IsZero()) {
			continue
		}
		if !first {
			sw.write(",")
		}
		first = false
		sw.newline(1)
		sw.value(key, 1)
		sw.write(":")
		if pretty {
			sw.write(" ")
		}
		if fv.Kind() == reflect.Slice && !fv.IsNil() {
			sw.list(fv)
		} else {
			sw.value(fv.Interface(), 1)
		}
	}
	if !first {
		sw.newline(0)
	}
	sw.write("}\n")
	if sw.err != nil {
		return sw.err
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("flush: %w", err)
	}
	return nil
}

// snapshotWriter keeps the first error; later writes do nothing.
type snapshotWriter struct {
	w      *bufio.Writer
	buf    bytes.Buffer
	enc    *json.Encoder
	pretty bool
	err    error
}

func (s *snapshotWriter) write(str string) {
	if s.err == nil {
		_, s.err = s.w.WriteString(str)
	}
}

func (s *snapshotWriter) newline(depth int) {
	if s.pretty {
		s.write("\n" + strings.Repeat("  ", depth))
	}
}

// value encodes one value that starts at the given nesting depth.
func (s *snapshotWriter) value(v any, depth int) {
	if s.err != nil {
		return
	}
	s.buf.Reset()
	if s.pretty {
		s.enc.SetIndent(strings.Repeat("  ", depth), "  ")
	}
	if err := s.enc.Encode(v); err != nil {
		s.err = fmt.Errorf("encode: %w", err)
		return
	}
	// Encode ends every value with a newline; the document has one at the end only.
	_, s.err = s.w.Write(bytes.TrimSuffix(s.buf.Bytes(), []byte("\n")))
}

// list writes a non-nil slice at depth 1, one element at a time.
func (s *snapshotWriter) list(v reflect.Value) {
	if v.Len() == 0 {
		s.write("[]")
		return
	}
	s.write("[")
	for i := range v.Len() {
		if i > 0 {
			s.write(",")
		}
		s.newline(2)
		s.value(v.Index(i).Interface(), 2)
	}
	s.newline(1)
	s.write("]")
}

// jsonField reads the json tag of a top-level Snapshot field. The snapshot
// uses plain names and the omitempty/omitzero options only; the test compares
// the output with encoding/json for every field.
func jsonField(f reflect.StructField) (key string, omitEmpty, omitZero, ok bool) {
	if !f.IsExported() {
		return "", false, false, false
	}
	tag := f.Tag.Get("json")
	if tag == "-" {
		return "", false, false, false
	}
	name, opts, _ := strings.Cut(tag, ",")
	if name == "" {
		name = f.Name
	}
	for o := range strings.SplitSeq(opts, ",") {
		switch o {
		case "omitempty":
			omitEmpty = true
		case "omitzero":
			omitZero = true
		}
	}
	return name, omitEmpty, omitZero, true
}

// isEmpty is encoding/json's rule for omitempty.
func isEmpty(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Interface, reflect.Pointer:
		return v.IsZero()
	default:
		return false
	}
}
