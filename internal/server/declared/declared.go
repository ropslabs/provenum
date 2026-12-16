// Package declared reads the versions a container's image declares for its
// software (ROADMAP M4 step 2.6): the allowlisted version variables of the
// image's configuration (PHP_VERSION, NODE_VERSION, JAVA_VERSION, …,
// model.ImageVersionEnv) and its OCI version label. Official images build
// PHP, Node.js, Python or Java from source or install them from their own
// repository, so no package list holds them; the image says which version
// it carries. Such a version is known, but not confirmed by the
// distributor: it is shown and searched (with ranges compared by
// upstream's rules), never matched against advisories.
package declared

import (
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/imageref"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Decl is a version an image declares.
type Decl struct {
	// Product is what the version is of: php, node, java, … or, for the
	// OCI label, the image's repository name.
	Product string `json:"product"`
	// Version is the value as declared ("jdk-21.0.5+11").
	Version string `json:"version"`
	// Source is where it is declared: the variable ("PHP_VERSION") or
	// "label org.opencontainers.image.version".
	Source string `json:"source"`
}

// product is the software a version variable declares, the other names it
// is searched by, and its name for people.
type product struct {
	name    string
	aliases []string
	display string
}

// envProducts maps the variables of model.ImageVersionEnv to products
// (checked against the official Dockerfiles, testdata/imagemeta).
var envProducts = map[string]product{
	"HTTPD_VERSION":   {"httpd", []string{"apache2", "apache"}, "Apache httpd"},
	"JAVA_VERSION":    {"java", []string{"openjdk", "jdk", "jre"}, "Java"},
	"MARIADB_VERSION": {"mariadb", nil, "MariaDB"},
	"MYSQL_VERSION":   {"mysql", nil, "MySQL"},
	"NGINX_VERSION":   {"nginx", nil, "nginx"},
	"NODE_VERSION":    {"node", []string{"nodejs"}, "Node.js"},
	"PG_VERSION":      {"postgresql", []string{"postgres"}, "PostgreSQL"},
	"PHP_VERSION":     {"php", nil, "PHP"},
	"PYTHON_VERSION":  {"python", []string{"python3"}, "Python"},
	"REDIS_VERSION":   {"redis", nil, "Redis"},
	"TOMCAT_VERSION":  {"tomcat", nil, "Tomcat"},
}

// Labels read with the OCI version.
const (
	LabelVersion = "org.opencontainers.image.version"
	labelTitle   = "org.opencontainers.image.title"
	labelRefName = "org.opencontainers.image.ref.name"
)

// FromImage returns the versions a container's image declares, variables
// first. The OCI version label counts only when the image's title or
// reference name (its first word, in lower case) is the image's repository
// name: labels are inherited, so an image built on ubuntu (version 24.04,
// no title) or on mariadb ("MariaDB Database") must not declare that
// version as its own. A product a variable declares is not declared again
// by the label.
func FromImage(meta []store.ImageMeta, image string) []Decl {
	var out []Decl
	labels := map[string]string{}
	for _, m := range meta {
		switch m.Kind {
		case "env":
			if p, ok := envProducts[m.Key]; ok && !slices.ContainsFunc(out, func(d Decl) bool { return d.Product == p.name }) {
				out = append(out, Decl{Product: p.name, Version: m.Value, Source: m.Key})
			}
		case "label":
			labels[m.Key] = m.Value
		}
	}
	repo := imageref.RepoName(image)
	if v := labels[LabelVersion]; v != "" && repo != "" && !slices.ContainsFunc(out, func(d Decl) bool { return d.Product == repo }) &&
		(firstWord(labels[labelTitle]) == repo || firstWord(labels[labelRefName]) == repo) {
		out = append(out, Decl{Product: repo, Version: v, Source: "label " + LabelVersion})
	}
	return out
}

func firstWord(s string) string {
	f := strings.Fields(strings.ToLower(s))
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// Names returns the names a product is searched by: its name and aliases.
func Names(prod string) []string {
	for _, p := range envProducts {
		if p.name == prod {
			return append([]string{p.name}, p.aliases...)
		}
	}
	return []string{prod}
}

// Display returns a product's name for people ("PHP", "Node.js"); a
// product only a label declares is named as it is.
func Display(prod string) string {
	for _, p := range envProducts {
		if p.name == prod {
			return p.display
		}
	}
	return prod
}

// Products returns the product of each variable (for tests and docs).
func Products() map[string]string {
	out := make(map[string]string, len(envProducts))
	for k, p := range envProducts {
		out[k] = p.name
	}
	return out
}
