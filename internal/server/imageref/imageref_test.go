package imageref

import "testing"

func TestMatch(t *testing.T) {
	digests := []string{"nginx@sha256:d5792f71a9496b833bc08ea834a758c46e2b6a6306c10f4be926f38a656cdc1c"}
	tests := []struct {
		image, pattern string
		want           bool
	}{
		{"docker.io/library/nginx:1.27-bookworm", "nginx:1.27*", true},
		{"nginx:1.27-bookworm", "docker.io/library/nginx:1.27*", true},
		{"nginx:1.26", "nginx:1.27*", false},
		{"nginx", "nginx:latest", true},
		{"nginx", "nginx:1.27", false},
		{"ghcr.io/org/app:2", "ghcr.io/org/app", true},
		{"ghcr.io/org/app:2", "ghcr.io/org/app:3", false},
		{"ghcr.io/org/nginx:2", "nginx:2", false},
		// A name: the repository's last path element, any registry and tag.
		{"ghcr.io/org/nginx:2", "nginx", true},
		{"ghcr.io/Org/App:2", "app", true},
		{"ghcr.io/Org/App:2", "App", true},
		{"php:8.2-fpm", "php*", true},
		{"phpmyadmin:5", "php", false},
		{"php:8.2-fpm", "php:*", true},
		{"php:8.2-fpm", "php:8.3*", false},
		{"bitnami/php-fpm:8.2", "php:*", false},
		{"nginx@sha256:d5792f71", "nginx", true},
		// A digest: of the image ID or a repository digest.
		{"nginx:1.30.4", "sha256:1111", true},
		{"nginx:1.30.4", "sha256:d5792f71", true},
		{"nginx:1.30.4", "sha256:2222", false},
	}
	for _, tt := range tests {
		if got := Compile(tt.pattern).Match(tt.image, "sha256:1111aaaa", digests); got != tt.want {
			t.Errorf("%s matches %s = %v, want %v", tt.pattern, tt.image, got, tt.want)
		}
	}
	if RepoName("ghcr.io/Org/App:2") != "app" || RepoName("nginx@sha256:abc") != "nginx" {
		t.Error("RepoName")
	}
	if ShortDigest("sha256:1111aaaabbbbcccc0000") != "sha256:1111aaaabbbb" || ShortDigest("abc") != "abc" {
		t.Error("ShortDigest")
	}
}
