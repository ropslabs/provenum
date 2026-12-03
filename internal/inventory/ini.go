package inventory

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"strings"
)

// ParseINI parses an INI inventory.
func ParseINI(b []byte) ([]Host, error) {
	in := newInv()
	in.group("all")
	section, kind := "ungrouped", "hosts"
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name := line[1 : len(line)-1]
			section, kind = name, "hosts"
			if g, k, ok := strings.Cut(name, ":"); ok {
				section, kind = g, k
				if k != "vars" && k != "children" {
					return nil, fmt.Errorf("line %d: unknown section type %q", n, line)
				}
			}
			if section == "" {
				return nil, fmt.Errorf("line %d: empty group name", n)
			}
			in.group(section)
			if kind != "vars" {
				in.declared[section] = true
			}
			continue
		}
		var err error
		switch kind {
		case "hosts":
			err = in.iniHost(section, line)
		case "vars":
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				err = fmt.Errorf("want key=value, got %q", line)
				break
			}
			g := in.group(section)
			g.vars.set(strings.TrimSpace(key), unquote(strings.TrimSpace(value)), g.legacy)
		case "children":
			fields, ferr := splitShell(line)
			if ferr != nil || len(fields) == 0 {
				err = fmt.Errorf("bad child group line %q", line)
				break
			}
			g := in.group(section)
			g.children = append(g.children, fields[0])
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read inventory: %w", err)
	}
	return in.resolve()
}

// iniHost parses "name[:port] key=value …".
func (in *inv) iniHost(group, line string) error {
	fields, err := splitShell(line)
	if err != nil {
		return err
	}
	if len(fields) == 0 {
		return nil
	}
	pattern, port := splitPort(fields[0])
	names, err := expand(pattern)
	if err != nil {
		return err
	}
	for _, name := range names {
		v := in.host(name, group)
		lg := in.legacy[name]
		if port != "" {
			v.set("ansible_port", port, lg)
		}
		for _, kv := range fields[1:] {
			k, val, ok := strings.Cut(kv, "=")
			if !ok {
				return fmt.Errorf("host %s: want key=value, got %q", name, kv)
			}
			v.set(k, unquote(val), lg)
		}
	}
	return nil
}

// splitPort splits "host:port". The colon must be the only one outside
// [...] (ranges like web[01:03] contain colons) and be followed by digits;
// a bare IPv6 address has no port, "[2001:db8::1]:2222" has one.
func splitPort(p string) (host, port string) {
	if strings.HasPrefix(p, "[") {
		if i := strings.Index(p, "]"); i > 0 {
			if _, err := netip.ParseAddr(p[1:i]); err == nil {
				if rest, ok := strings.CutPrefix(p[i+1:], ":"); ok && isDigits(rest) {
					return p[1:i], rest
				}
				return p[1:i], ""
			}
		}
	}
	depth, last, count := 0, -1, 0
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '[':
			depth++
		case ']':
			depth--
		case ':':
			if depth == 0 {
				last, count = i, count+1
			}
		}
	}
	if count == 1 && isDigits(p[last+1:]) {
		return p[:last], p[last+1:]
	}
	return p, ""
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// splitShell splits a line like Python's shlex with comments: whitespace
// separates fields, quotes group, # outside quotes starts a comment.
func splitShell(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inField := false
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote == '"' && c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
		case quote != 0:
			cur.WriteByte(c)
		case c == '\'' || c == '"':
			quote, inField = c, true
		case c == '#' && !inField:
			i = len(s)
		case c == ' ' || c == '\t':
			if inField {
				out = append(out, cur.String())
				cur.Reset()
				inField = false
			}
		case c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			inField = true
		default:
			cur.WriteByte(c)
			inField = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in %q", s)
	}
	if inField {
		out = append(out, cur.String())
	}
	return out, nil
}

// unquote removes one level of matching quotes (values in [group:vars] are
// strings; inline values are Python literals, of which only strings and
// numbers matter here).
func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}
