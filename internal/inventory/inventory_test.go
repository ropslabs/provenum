package inventory

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func summary(hosts []Host) string {
	var b strings.Builder
	for _, h := range hosts {
		fmt.Fprintf(&b, "%s %s:%d %s [%s]\n", h.Name, h.Address, h.Port, h.User, strings.Join(h.Groups, ","))
	}
	return b.String()
}

// Both fixtures describe the same inventory; precedence: all < prod < web/db < host.
const want = `bastion.example.com 192.0.2.5:22 admin []
web01.example.com web01.example.com:22022 webadmin [prod,web]
web02.example.com web02.example.com:22022 webadmin [prod,web]
web03.example.com web03.example.com:22022 webadmin [prod,web]
web-canary.example.com 192.0.2.40:2222 webadmin [prod,web]
db-a.example.com db-a.example.com:22 deploy [db,prod]
db-b.example.com db-b.example.com:22 deploy [db,prod]
db-old.example.com 192.0.2.61:2200 ops [db,prod]
`

func TestFixtures(t *testing.T) {
	for _, f := range []string{"inventory.ini", "inventory.yml"} {
		hosts, err := ParseFile(filepath.Join("..", "..", "testdata", "ansible", f))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if got := summary(hosts); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", f, got, want)
		}
	}
}

func TestExpand(t *testing.T) {
	for pattern, want := range map[string]string{
		"web[01:03].example": "web01.example web02.example web03.example",
		"web[1:3]":           "web1 web2 web3",
		"web[08:11]":         "web08 web09 web10 web11",
		"www[01:07:3]":       "www01 www04 www07",
		"db-[a:c]":           "db-a db-b db-c",
		"r[1:2]-n[a:b]":      "r1-na r1-nb r2-na r2-nb",
		"plain.example":      "plain.example",
	} {
		got, err := expand(pattern)
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%s: %v %v", pattern, got, err)
		}
	}
	for _, bad := range []string{"web[3:1]", "web[1:x]", "web[1:5", "web[a:5]", "web[1:2:0]", "web[0:9999999]"} {
		if _, err := expand(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestSplitPort(t *testing.T) {
	for in, want := range map[string]string{
		"host.example:2222":  "host.example 2222",
		"host.example":       "host.example ",
		"web[01:03].ex:2222": "web[01:03].ex 2222",
		"web[01:03].ex":      "web[01:03].ex ",
		"2001:db8::1":        "2001:db8::1 ",
		"[2001:db8::1]:2222": "2001:db8::1 2222",
		"host:notaport":      "host:notaport ",
	} {
		h, p := splitPort(in)
		if h+" "+p != want {
			t.Errorf("%s: %q %q", in, h, p)
		}
	}
}

func TestINIDetails(t *testing.T) {
	hosts, err := ParseINI([]byte(`
a.example ansible_host="192.0.2.1 " ansible_user='u1' # comment ansible_port=9
b.example ansible_ssh_port=2022 ansible_port=2023
c.example ansible_port=2023 ansible_ssh_port=2022
d.example ansible_ssh_user=legacy
[g]
e.example
[g:vars]
ansible_user = from-group
`))
	if err != nil {
		t.Fatal(err)
	}
	got := summary(hosts)
	for _, line := range []string{
		"a.example 192.0.2.1 :0 u1 []",
		"b.example b.example:2023  []", // the current name wins over the legacy one
		"c.example c.example:2023  []",
		"d.example d.example:0 legacy []",
		"e.example e.example:0 from-group [g]",
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %q in:\n%s", line, got)
		}
	}
}

func TestRejects(t *testing.T) {
	for name, tt := range map[string]struct{ format, in, want string }{
		"template":      {"ini", "a ansible_host=\"{{ lookup('env','X') }}\"\n", "template"},
		"vault yaml":    {"yaml", "all:\n  hosts:\n    a:\n      ansible_user: !vault |\n        $ANSIBLE_VAULT;1.1;AES256\n        6162\n", "vault"},
		"vault ini":     {"ini", "a\n[all:vars]\nansible_user=$ANSIBLE_VAULT;1.1;AES256\n", "vault"},
		"bad port":      {"ini", "a ansible_port=ssh\n", "not a port"},
		"unknown child": {"ini", "[p:children]\nnope\n", "unknown child"},
		"cycle":         {"yaml", "all:\n  children:\n    a:\n      children:\n        b:\n          children:\n            a:\n", "ancestor"},
		"section":       {"ini", "[g:hostvars]\n", "unknown section"},
		"vars only":     {"ini", "a\n[g:vars]\nansible_user=x\n", "never defined"},
		"quote":         {"ini", "a ansible_user='x\n", "unterminated"},
		"yaml key":      {"yaml", "all:\n  host:\n    a:\n", "unknown key"},
		"yaml list":     {"yaml", "- a\n- b\n", "mapping"},
	} {
		var err error
		if tt.format == "ini" {
			_, err = ParseINI([]byte(tt.in))
		} else {
			_, err = ParseYAML([]byte(tt.in))
		}
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
}

func TestYAMLTopLevelGroupsWithoutAll(t *testing.T) {
	hosts, err := ParseYAML([]byte("web:\n  hosts:\n    w1:\n    w2:\n      ansible_port: 2200\nungrouped:\n  hosts:\n    u1:\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := summary(hosts); got != "w1 w1:0  [web]\nw2 w2:2200  [web]\nu1 u1:0  []\n" {
		t.Errorf("%s", got)
	}
}

func TestDynamicInventoryRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "inventory.py")
	if err := os.WriteFile(p, []byte("#!/usr/bin/env python3\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseFile(p); err == nil || !strings.Contains(err.Error(), "ansible-inventory") {
		t.Errorf("executable inventory: %v", err)
	}
}
