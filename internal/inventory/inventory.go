// Package inventory reads static Ansible inventories (INI and YAML) into
// hosts with their connection address, port, user and groups.
//
// Format as documented in the Ansible inventory guide
// (docs.ansible.com/ansible/latest/inventory_guide/intro_inventory.html and
// the ini/yaml inventory plugin pages, checked 2026-12-03):
//   - INI: [group], [group:vars], [group:children]; host lines with
//     key=value pairs (shell-like quoting, # comments); "host:port"; hosts
//     before any section are ungrouped; lines starting with # or ; are comments.
//   - YAML: groups with hosts:, vars: and children:, normally below all:;
//     top-level groups without all: are accepted as well.
//   - Ranges in host names in both formats: www[01:50], www[01:50:2], db-[a:f].
//   - Variable precedence, lowest first: all, parent groups, child groups
//     (same depth: alphabetical), host. Membership in a child group implies
//     membership in its parents.
//
// Only ansible_host, ansible_port and ansible_user (and their legacy
// ansible_ssh_* names) are read. Dynamic inventories, templated values
// ("{{ … }}") and vault-encrypted values are not supported and are reported
// as errors, never guessed.
package inventory

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Host is one host of an inventory.
type Host struct {
	Name    string
	Address string // ansible_host, else Name
	Port    int    // ansible_port; 0 if not set
	User    string // ansible_user; "" if not set
	Groups  []string
}

// maxHosts bounds range expansion.
const maxHosts = 100000

// connection variables and their legacy aliases.
var aliases = map[string]string{
	"ansible_host": "ansible_host", "ansible_ssh_host": "ansible_host",
	"ansible_port": "ansible_port", "ansible_ssh_port": "ansible_port",
	"ansible_user": "ansible_user", "ansible_ssh_user": "ansible_user",
}

// vars holds the connection variables of one level (host or group).
type vars map[string]string

// set records key=value if key is a connection variable. The current name
// wins over a legacy alias on the same level.
func (v vars) set(key, value string, legacy map[string]bool) {
	canon, ok := aliases[key]
	if !ok {
		return
	}
	if key != canon {
		if _, exists := v[canon]; exists && !legacy[canon] {
			return
		}
		legacy[canon] = true
	} else {
		delete(legacy, canon)
	}
	v[canon] = value
}

type group struct {
	name     string
	vars     vars
	legacy   map[string]bool
	children []string
	hosts    []string
}

// inv is the parsed structure shared by both formats.
type inv struct {
	groups    map[string]*group
	hostVars  map[string]vars
	hostOrder []string
	hostSeen  map[string]bool
	legacy    map[string]map[string]bool
	declared  map[string]bool // groups with a [group] or [group:children] section, or a YAML key
}

func newInv() *inv {
	return &inv{groups: map[string]*group{}, hostVars: map[string]vars{}, hostSeen: map[string]bool{}, legacy: map[string]map[string]bool{}, declared: map[string]bool{"all": true, "ungrouped": true}}
}

func (in *inv) group(name string) *group {
	g, ok := in.groups[name]
	if !ok {
		g = &group{name: name, vars: vars{}, legacy: map[string]bool{}}
		in.groups[name] = g
	}
	return g
}

func (in *inv) host(name, groupName string) vars {
	if !in.hostSeen[name] {
		in.hostSeen[name] = true
		in.hostOrder = append(in.hostOrder, name)
		in.hostVars[name] = vars{}
		in.legacy[name] = map[string]bool{}
	}
	if groupName != "" {
		g := in.group(groupName)
		if !slices.Contains(g.hosts, name) {
			g.hosts = append(g.hosts, name)
		}
	}
	return in.hostVars[name]
}

// ParseFile reads an inventory file; .yml, .yaml and .json are YAML,
// everything else INI.
func ParseFile(path string) ([]Host, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yml", ".yaml", ".json":
		return ParseYAML(b)
	}
	if fi, err := os.Stat(path); err == nil && fi.Mode()&0o111 != 0 {
		return nil, fmt.Errorf("inventory %s is executable: dynamic inventories are not supported; export it with `ansible-inventory -i %s --list -y > inventory.yml`", path, path)
	}
	return ParseINI(b)
}

// resolve turns the parsed structure into hosts.
func (in *inv) resolve() ([]Host, error) {
	parents := map[string][]string{}
	for _, g := range in.groups {
		if !in.declared[g.name] {
			return nil, fmt.Errorf("group %s is used but never defined", g.name)
		}
		for _, c := range g.children {
			if !in.declared[c] {
				return nil, fmt.Errorf("group %s lists unknown child group %s", g.name, c)
			}
			parents[c] = append(parents[c], g.name)
		}
	}
	// depth: distance from "all"; a cycle is an error.
	depth := map[string]int{}
	var walk func(string, []string) (int, error)
	walk = func(name string, path []string) (int, error) {
		if d, ok := depth[name]; ok {
			return d, nil
		}
		if slices.Contains(path, name) {
			return 0, fmt.Errorf("group %s is its own ancestor (%s)", name, strings.Join(append(path, name), " → "))
		}
		d := 1
		if name == "all" {
			d = 0
		}
		for _, p := range parents[name] {
			pd, err := walk(p, append(path, name))
			if err != nil {
				return 0, err
			}
			d = max(d, pd+1)
		}
		depth[name] = d
		return d, nil
	}
	for name := range in.groups {
		if _, err := walk(name, nil); err != nil {
			return nil, err
		}
	}
	ancestors := func(name string) []string {
		seen := map[string]bool{}
		var visit func(string)
		visit = func(n string) {
			if seen[n] {
				return
			}
			seen[n] = true
			for _, p := range parents[n] {
				visit(p)
			}
		}
		visit(name)
		out := make([]string, 0, len(seen))
		for n := range seen {
			out = append(out, n)
		}
		return out
	}
	hostGroups := map[string]map[string]bool{}
	for _, g := range in.groups {
		for _, h := range g.hosts {
			if hostGroups[h] == nil {
				hostGroups[h] = map[string]bool{}
			}
			for _, a := range ancestors(g.name) {
				hostGroups[h][a] = true
			}
		}
	}

	var out []Host
	var errs []error
	for _, name := range in.hostOrder {
		groups := make([]string, 0, len(hostGroups[name]))
		for g := range hostGroups[name] {
			if g != "all" && g != "ungrouped" {
				groups = append(groups, g)
			}
		}
		// Variables: all, then groups by depth (alphabetical within a depth), then the host.
		order := append([]string{}, groups...)
		slices.SortFunc(order, func(a, b string) int {
			if depth[a] != depth[b] {
				return depth[a] - depth[b]
			}
			return strings.Compare(a, b)
		})
		v := vars{}
		levels := []vars{}
		if g, ok := in.groups["all"]; ok {
			levels = append(levels, g.vars)
		}
		for _, g := range order {
			levels = append(levels, in.groups[g].vars)
		}
		levels = append(levels, in.hostVars[name])
		for _, l := range levels {
			for k, val := range l {
				v[k] = val
			}
		}
		h, err := hostFrom(name, v)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		slices.Sort(groups)
		h.Groups = groups
		out = append(out, h)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return out, nil
}

func hostFrom(name string, v vars) (Host, error) {
	for k, val := range v {
		if strings.Contains(val, "{{") || strings.Contains(val, "{%") {
			return Host{}, fmt.Errorf("host %s: %s is a template (%q); templated values are not supported", name, k, val)
		}
		if strings.HasPrefix(strings.TrimSpace(val), "$ANSIBLE_VAULT") {
			return Host{}, fmt.Errorf("host %s: %s is vault-encrypted; vault values are not supported", name, k)
		}
	}
	h := Host{Name: name, Address: name, User: v["ansible_user"]}
	if a := v["ansible_host"]; a != "" {
		h.Address = a
	}
	if p := v["ansible_port"]; p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return Host{}, fmt.Errorf("host %s: ansible_port %q is not a port number", name, p)
		}
		h.Port = n
	}
	return h, nil
}

// expand expands host ranges: www[01:03] → www01 www02 www03; [a:c]; [1:9:2].
func expand(pattern string) ([]string, error) {
	open := strings.IndexByte(pattern, '[')
	if open < 0 {
		return []string{pattern}, nil
	}
	closing := strings.IndexByte(pattern[open:], ']')
	if closing < 0 {
		return nil, fmt.Errorf("host pattern %q: missing ]", pattern)
	}
	closing += open
	head, spec, tail := pattern[:open], pattern[open+1:closing], pattern[closing+1:]
	parts := strings.Split(spec, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return nil, fmt.Errorf("host pattern %q: want [start:end] or [start:end:step]", pattern)
	}
	step := 1
	if len(parts) == 3 {
		s, err := strconv.Atoi(parts[2])
		if err != nil || s < 1 {
			return nil, fmt.Errorf("host pattern %q: bad step", pattern)
		}
		step = s
	}
	var items []string
	start, end := parts[0], parts[1]
	if a, err1 := strconv.Atoi(start); err1 == nil {
		b, err2 := strconv.Atoi(end)
		if err2 != nil || b < a || a < 0 {
			return nil, fmt.Errorf("host pattern %q: bad numeric range", pattern)
		}
		if (b-a)/step+1 > maxHosts {
			return nil, fmt.Errorf("host pattern %q: more than %d hosts", pattern, maxHosts)
		}
		width := 0
		if len(start) > 1 && start[0] == '0' {
			width = len(start)
		}
		for i := a; i <= b; i += step {
			items = append(items, fmt.Sprintf("%0*d", width, i))
		}
	} else {
		if len(start) != 1 || len(end) != 1 || !isLetter(start[0]) || !isLetter(end[0]) || end[0] < start[0] {
			return nil, fmt.Errorf("host pattern %q: bad range", pattern)
		}
		for c := start[0]; c <= end[0]; c += byte(step) {
			items = append(items, string(c))
			if int(c)+step > 'z' {
				break
			}
		}
	}
	rest, err := expand(tail)
	if err != nil {
		return nil, err
	}
	if len(items)*len(rest) > maxHosts {
		return nil, fmt.Errorf("host pattern %q: more than %d hosts", pattern, maxHosts)
	}
	out := make([]string, 0, len(items)*len(rest))
	for _, it := range items {
		for _, r := range rest {
			out = append(out, head+it+r)
		}
	}
	return out, nil
}

func isLetter(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
