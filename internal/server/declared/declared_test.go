package declared

import (
	"bufio"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// TestEveryVariableHasAProduct: the collector's allowlist and the products
// are the same set.
func TestEveryVariableHasAProduct(t *testing.T) {
	ps := Products()
	for _, k := range model.ImageVersionEnv() {
		if ps[k] == "" {
			t.Errorf("%s has no product", k)
		}
	}
	if len(ps) != len(model.ImageVersionEnv()) {
		t.Errorf("products %v, allowlist %v", ps, model.ImageVersionEnv())
	}
	for _, k := range []string{LabelVersion, labelTitle, labelRefName} {
		if !slices.Contains(model.ImageVersionLabels(), k) {
			t.Errorf("label %s is not collected", k)
		}
	}
}

// TestOfficialImages: every value the official Dockerfiles declare
// (testdata/imagemeta) is read, and its product is the image's.
func TestOfficialImages(t *testing.T) {
	f, err := os.Open("../../../testdata/imagemeta/official-images.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	product := map[string]string{"eclipse-temurin": "java", "openjdk": "java", "postgres": "postgresql"}
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "#") {
			continue
		}
		c := strings.Split(sc.Text(), "\t")
		img, kind, key, value := c[0], c[2], c[3], c[4]
		if kind != "env" {
			continue
		}
		n++
		want := product[img]
		if want == "" {
			want = img
		}
		if got := Products()[key]; got != want {
			t.Errorf("%s %s: product %q, want %q", img, key, got, want)
		}
		if _, err := Parse(want, value); err != nil {
			t.Errorf("%s %s=%s: %v", img, key, value, err)
		}
	}
	if n < 60 {
		t.Errorf("only %d values", n)
	}
}

func TestParse(t *testing.T) {
	for _, tt := range []struct{ product, in, want string }{
		{"php", "8.3.11", "8.3.11"},
		{"php", "8.4.29RC1", "8.4.29rc1"},
		{"python", "3.16.0a3", "3.16.0alpha3"},
		{"python", "3.13.0rc2", "3.13.0rc2"},
		{"node", "27.0.0-alpha.0.3.0", "27.0.0alpha0.3.0"},
		{"node", "v22.11.0", "22.11.0"},
		{"java", "jdk-21.0.5+11", "21.0.5+11"},
		{"java", "21.0.5+11", "21.0.5+11"},
		{"java", "jdk-21.0.13.1+2", "21.0.13.1+2"},
		{"java", "jdk8u432-b06", "8.0.432+6"},
		{"java", "8u432", "8.0.432"},
		{"java", "1.8.0_432", "8.0.432"},
		{"java", "28-ea+28", "28beta+28"},
		{"postgresql", "17.10-1.pgdg12+1", "17.10"},
		{"postgresql", "17.10", "17.10"},
		{"postgresql", "18~beta3-1.pgdg13+1", "18beta3"},
		{"mariadb", "1:11.4.14+maria~ubu2404", "11.4.14"},
		{"mysql", "8.4.13.1-1.el9", "8.4.13.1"},
		{"nginx", "1.30.4", "1.30.4"},
	} {
		v, err := Parse(tt.product, tt.in)
		if err != nil || v.String() != tt.want {
			t.Errorf("Parse(%s, %s) = %s, %v; want %s", tt.product, tt.in, v, err, tt.want)
		}
	}
	for _, bad := range []string{"", "latest", "8.3.x", "abc", "8.3.11+build", "1.2.3-foo"} {
		if v, err := Parse("php", bad); err == nil {
			t.Errorf("Parse(%q) = %v, want error", bad, v)
		}
	}
}

func TestCompare(t *testing.T) {
	for _, tt := range []struct {
		product, a, b string
		want          string
	}{
		{"php", "8.3.11", "8.3.11", "="},
		{"php", "8.3.10", "8.3.11", "<"},
		{"php", "8.3.9", "8.3.11", "<"}, // numbers, not strings
		{"php", "8.10.0", "8.9.9", ">"},
		{"php", "8.3", "8.3.0", "="},
		{"php", "8.3.11", "8.3", ">"},
		{"php", "8.4.0RC1", "8.4.0", "<"},
		{"php", "8.4.0RC2", "8.4.0RC1", ">"},
		{"python", "3.14.0a2", "3.14.0b1", "<"},
		{"python", "3.14.0b1", "3.14.0rc1", "<"},
		{"node", "27.0.0-alpha.0.3.0", "26.15.0", ">"},
		{"node", "27.0.0-alpha.0.3.0", "27.0.0", "<"},
		{"java", "jdk-21.0.5+11", "21.0.5+10", ">"},
		{"java", "jdk-21.0.5+11", "21.0.5", "="}, // no build searched: release only
		{"java", "jdk-21.0.5+11", "21.0.6", "<"},
		{"java", "jdk-21.0.13.1+2", "21.0.13", ">"},
		{"java", "jdk8u432-b06", "8u432", "="},
		{"java", "jdk8u432-b06", "1.8.0_433", "<"},
		{"java", "jdk8u432-b06", "21", "<"},
		{"java", "28-ea+28", "28", "<"},
		{"postgresql", "17.10-1.pgdg12+1", "17.9", ">"},
		{"postgresql", "17.10-1.pgdg12+1", "17.10", "="},
		{"mariadb", "1:11.4.14+maria~ubu2404", "11.4.15", "<"},
		{"mysql", "8.4.13.1-1.el9", "8.4.13", ">"},
		{"php", "8.3.11", "latest", ""},
	} {
		if got := CompareTo(tt.product, tt.a, tt.b); got != tt.want {
			t.Errorf("CompareTo(%s, %s, %s) = %q, want %q", tt.product, tt.a, tt.b, got, tt.want)
		}
	}
}

func TestInRange(t *testing.T) {
	b := func(s ...string) []Bound {
		var out []Bound
		for _, x := range s {
			op, v := SplitOp(x)
			out = append(out, Bound{Op: op, Version: v})
		}
		return out
	}
	for _, tt := range []struct {
		product, v string
		bounds     []Bound
		in, ok     bool
	}{
		{"php", "8.3.10", b("<8.3.11"), true, true},
		{"php", "8.3.11", b("<8.3.11"), false, true},
		{"php", "8.3.11", b("<=8.3.11"), true, true},
		{"php", "8.2.36", b(">=8.3", "<8.3.11"), false, true},
		{"php", "8.3.0", b(">=8.3", "<8.3.11"), true, true},
		{"php", "8.4.0RC1", b(">=8.3", "<8.4"), true, true}, // a pre-release of 8.4 is below 8.4
		{"php", "8.3.5", b("=8.3.5"), true, true},
		{"php", "8.3.5", b("==8.3.5"), true, true},
		{"php", "8.3.5", b(">8.3.5"), false, true},
		{"java", "jdk-21.0.5+11", b("<21.0.6"), true, true},
		{"java", "jdk-21.0.5+11", b("<jdk-21.0.5+11"), false, true},
		{"java", "jdk-21.0.5+11", b(">=21.0.5+11"), true, true},
		{"java", "jdk-21.0.5+11", b("<21.0.5+12"), true, true},
		{"java", "jdk8u432-b06", b("<8u441"), true, true},
		{"postgresql", "17.10-1.pgdg12+1", b("<17.11"), true, true},
		{"php", "8.3.x", b("<8.3.11"), false, false},
		{"php", "8.3.1", b("<latest"), false, false},
	} {
		in, ok := InRange(tt.product, tt.v, tt.bounds)
		if in != tt.in || ok != tt.ok {
			t.Errorf("InRange(%s, %s, %v) = %v, %v; want %v, %v", tt.product, tt.v, tt.bounds, in, ok, tt.in, tt.ok)
		}
	}
}

func TestFromImage(t *testing.T) {
	env := func(k, v string) store.ImageMeta { return store.ImageMeta{Kind: "env", Key: k, Value: v} }
	label := func(k, v string) store.ImageMeta { return store.ImageMeta{Kind: "label", Key: k, Value: v} }
	for _, tt := range []struct {
		name  string
		image string
		meta  []store.ImageMeta
		want  []Decl
	}{
		{"php", "php:8.3-apache", []store.ImageMeta{env("PHP_VERSION", "8.3.11")}, []Decl{{"php", "8.3.11", "PHP_VERSION"}}},
		{"tomcat with Java", "tomcat:10.1", []store.ImageMeta{env("JAVA_VERSION", "jdk-21.0.5+11"), env("TOMCAT_VERSION", "10.1.34")},
			[]Decl{{"java", "jdk-21.0.5+11", "JAVA_VERSION"}, {"tomcat", "10.1.34", "TOMCAT_VERSION"}}},
		{"ubuntu's label is inherited, without a title", "ghcr.io/org/app:1", []store.ImageMeta{label(LabelVersion, "24.04")}, nil},
		{"ubuntu itself has no title either", "ubuntu:24.04", []store.ImageMeta{label(LabelVersion, "24.04")}, nil},
		{"mariadb: the variable wins over the label", "mariadb:11.4", []store.ImageMeta{env("MARIADB_VERSION", "1:11.4.14+maria~ubu2404"),
			label(LabelVersion, "11.4.14"), label(labelTitle, "MariaDB Database")},
			[]Decl{{"mariadb", "1:11.4.14+maria~ubu2404", "MARIADB_VERSION"}}},
		{"an app built on mariadb keeps the variable only", "registry.example/shop:3", []store.ImageMeta{env("MARIADB_VERSION", "11.4.14"),
			label(LabelVersion, "11.4.14"), label(labelTitle, "MariaDB Database")},
			[]Decl{{"mariadb", "11.4.14", "MARIADB_VERSION"}}},
		{"an app with its own labels", "ghcr.io/org/gitea:1.22", []store.ImageMeta{label(LabelVersion, "1.22.3"), label(labelTitle, "Gitea")},
			[]Decl{{"gitea", "1.22.3", "label org.opencontainers.image.version"}}},
		{"reference name", "grafana/grafana:11", []store.ImageMeta{label(LabelVersion, "11.3.0"), label(labelRefName, "grafana")},
			[]Decl{{"grafana", "11.3.0", "label org.opencontainers.image.version"}}},
		{"unknown variable", "x", []store.ImageMeta{env("FOO_VERSION", "1")}, nil},
	} {
		got := FromImage(tt.meta, tt.image)
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: %+v, want %+v", tt.name, got, tt.want)
		}
	}
}

func TestNames(t *testing.T) {
	if got := Names("node"); !slices.Equal(got, []string{"node", "nodejs"}) {
		t.Errorf("node: %v", got)
	}
	if got := Names("gitea"); !slices.Equal(got, []string{"gitea"}) {
		t.Errorf("gitea: %v", got)
	}
}
