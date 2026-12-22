package api

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/ropslabs/provenum/internal/server/hostsetup"
	"github.com/ropslabs/provenum/internal/server/secrets"
	"github.com/ropslabs/provenum/internal/server/store"
)

// HostSetup is the answer of GET /api/v1/host-setup (ADR 0019): the command
// that prepares a host for SSH installed mode, and the one that undoes it.
type HostSetup struct {
	User               string `json:"user"`
	Home               string `json:"home"`
	AuthorizedKeysLine string `json:"authorized_keys_line"`
	Command            string `json:"command"`
	RemovalCommand     string `json:"removal_command"`
	// CLICommand starts the CLI where the server runs (cli_command), for
	// the CLI commands the web UI shows, such as `hosts confirm-key NAME`.
	CLICommand string `json:"cli_command"`
}

// hostSetup returns the setup command with the server's public key. It
// holds no input of the caller.
func (s *Server) hostSetup(w http.ResponseWriter, r *http.Request) {
	k, err := s.store.SSHKeyByName(r.Context(), "default")
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusServiceUnavailable, "this server has no SSH key (provenum init creates it)")
		return
	}
	if err != nil {
		s.internalError(w, "read the SSH key failed", err)
		return
	}
	cmd, err := hostsetup.Command(k.PublicKey)
	if err != nil {
		s.internalError(w, "setup command failed", err)
		return
	}
	writeJSON(w, http.StatusOK, HostSetup{User: hostsetup.User, Home: hostsetup.Home,
		AuthorizedKeysLine: secrets.AuthorizedKeysLine(k), Command: cmd, RemovalCommand: hostsetup.Removal, CLICommand: s.cli})
}

// maxPasted bounds the pasted output of the setup command.
const maxPasted = 16 << 10

// pastedFingerprint is a fingerprint from pasted `ssh-keygen -lf` output,
// with the key type ssh-keygen names at the end of its line ("ED25519",
// "ECDSA", "RSA"; "" if the line names none).
type pastedFingerprint struct {
	Fingerprint string
	Type        string
}

var (
	pastedFingerprintRe = regexp.MustCompile(`SHA256:[A-Za-z0-9+/]{43}`)
	pastedTypeRe        = regexp.MustCompile(`\(([A-Z0-9-]+)\)\s*$`)
)

// parsePasted reads the fingerprints from text, line by line. A token that
// only starts like a fingerprint (more base64 follows) is not one.
func parsePasted(text string) []pastedFingerprint {
	var out []pastedFingerprint
	for line := range strings.SplitSeq(text, "\n") {
		var fps []string
		for _, loc := range pastedFingerprintRe.FindAllStringIndex(line, -1) {
			if loc[1] < len(line) && strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=", rune(line[loc[1]])) {
				continue
			}
			fps = append(fps, line[loc[0]:loc[1]])
		}
		typ := ""
		if m := pastedTypeRe.FindStringSubmatch(line); m != nil && len(fps) == 1 {
			typ = m[1]
		}
		for _, fp := range fps {
			out = append(out, pastedFingerprint{Fingerprint: fp, Type: typ})
		}
	}
	return out
}

// keygenType is the name ssh-keygen -l gives a key type.
func keygenType(keyType string) string {
	switch {
	case keyType == "ssh-ed25519":
		return "ED25519"
	case strings.HasPrefix(keyType, "ecdsa-sha2-"):
		return "ECDSA"
	case keyType == "ssh-rsa":
		return "RSA"
	}
	return ""
}

// errKeyConflict means the host itself printed another key of a type the
// server was offered: the server does not talk to that host's sshd.
var errKeyConflict = errors.New("host key conflict")

// pickKey returns the first offered key (in the server's order of
// preference) whose fingerprint is among want. If want names a key type the
// host offers with another fingerprint, and that fingerprint is offered by
// no key at all, it fails with errKeyConflict: nothing is confirmed. found
// is false when no fingerprint matches exactly.
func pickKey(offered []string, want []pastedFingerprint) (key string, found bool, err error) {
	byFP := map[string]bool{}
	for _, o := range offered {
		if k, ok := keyInfo(o); ok {
			byFP[k.Fingerprint] = true
		}
	}
	for _, p := range want {
		if p.Type == "" || byFP[p.Fingerprint] {
			continue
		}
		for _, o := range offered {
			if k, ok := keyInfo(o); ok && keygenType(k.Type) == p.Type {
				return "", false, fmt.Errorf("%w: the host printed %s (%s), the server is offered %s", errKeyConflict, p.Fingerprint, p.Type, k.Fingerprint)
			}
		}
	}
	for _, o := range offered {
		k, ok := keyInfo(o)
		if !ok {
			continue
		}
		for _, p := range want {
			if p.Fingerprint == k.Fingerprint {
				return o, true, nil
			}
		}
	}
	return "", false, nil
}
