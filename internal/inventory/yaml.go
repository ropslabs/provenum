package inventory

import (
	"errors"
	"fmt"

	"go.yaml.in/yaml/v3"
)

// ParseYAML parses a YAML inventory (also the output of
// `ansible-inventory --list -y`).
func ParseYAML(b []byte) ([]Host, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	in := newInv()
	in.group("all")
	if len(doc.Content) == 0 {
		return in.resolve()
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("inventory: the top level must be a mapping of groups (all: …)")
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		name := root.Content[i].Value
		if err := in.yamlGroup(name, root.Content[i+1]); err != nil {
			return nil, err
		}
		if name != "all" {
			all := in.group("all")
			all.children = append(all.children, name)
		}
	}
	return in.resolve()
}

func (in *inv) yamlGroup(name string, n *yaml.Node) error {
	g := in.group(name)
	in.declared[name] = true
	if n == nil || n.Kind == yaml.ScalarNode && (n.Tag == "!!null" || n.Value == "") {
		return nil
	}
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("inventory line %d: group %s must be a mapping with hosts, vars or children", n.Line, name)
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, val := n.Content[i].Value, n.Content[i+1]
		switch key {
		case "hosts":
			if err := in.yamlHosts(name, val); err != nil {
				return err
			}
		case "vars":
			if err := yamlVars(val, g.vars, g.legacy, "group "+name); err != nil {
				return err
			}
		case "children":
			if isNull(val) {
				continue
			}
			if val.Kind != yaml.MappingNode {
				return fmt.Errorf("inventory line %d: children of %s must be a mapping", val.Line, name)
			}
			for j := 0; j+1 < len(val.Content); j += 2 {
				child := val.Content[j].Value
				g.children = append(g.children, child)
				if err := in.yamlGroup(child, val.Content[j+1]); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("inventory line %d: group %s: unknown key %q (want hosts, vars or children)", n.Content[i].Line, name, key)
		}
	}
	return nil
}

func (in *inv) yamlHosts(group string, n *yaml.Node) error {
	if isNull(n) {
		return nil
	}
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("inventory line %d: hosts of %s must be a mapping (host: or host: {vars})", n.Line, group)
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		names, err := expand(n.Content[i].Value)
		if err != nil {
			return fmt.Errorf("inventory line %d: %w", n.Content[i].Line, err)
		}
		for _, name := range names {
			v := in.host(name, group)
			if err := yamlVars(n.Content[i+1], v, in.legacy[name], "host "+name); err != nil {
				return err
			}
		}
	}
	return nil
}

func yamlVars(n *yaml.Node, v vars, legacy map[string]bool, what string) error {
	if isNull(n) {
		return nil
	}
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("inventory line %d: variables of %s must be a mapping", n.Line, what)
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, val := n.Content[i].Value, n.Content[i+1]
		if _, ok := aliases[key]; !ok {
			continue
		}
		if val.Tag == "!vault" {
			return fmt.Errorf("inventory line %d: %s: %s is vault-encrypted; vault values are not supported", val.Line, what, key)
		}
		if val.Kind != yaml.ScalarNode {
			return fmt.Errorf("inventory line %d: %s: %s must be a single value", val.Line, what, key)
		}
		v.set(key, val.Value, legacy)
	}
	return nil
}

func isNull(n *yaml.Node) bool {
	return n == nil || n.Kind == yaml.ScalarNode && (n.Tag == "!!null" || n.Value == "")
}
