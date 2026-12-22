package hostsetup

import (
	"crypto/ed25519"
	"crypto/rand"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// placeholder stands for the server's key in the golden file and the docs.
const placeholder = "<public key of the server>"

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s differs (go test -update to rewrite):\n%s", name, got)
	}
}

func TestCommandGolden(t *testing.T) {
	golden(t, "setup.golden", render(placeholder))
	golden(t, "removal.golden", Removal)
}

// The docs show both commands word for word, with the placeholder.
func TestCommandsInDocs(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "hosts.md"))
	if err != nil {
		t.Fatal(err)
	}
	for name, cmd := range map[string]string{"setup": render(placeholder), "removal": Removal} {
		if !strings.Contains(string(doc), "```sh\n"+cmd+"```\n") {
			t.Errorf("docs/hosts.md does not show the %s command as it is:\n%s", name, cmd)
		}
	}
}

func TestCommand(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	got, err := Command(key + " provenum")
	if err != nil {
		t.Fatal(err)
	}
	line := `printf '%s\n' 'restrict,command="sudo /usr/bin/provenum-collect" ` + key + ` provenum' > "$t/authorized_keys"`
	if !strings.Contains(got, "\n"+line+"\n") || strings.Contains(got, keyPlaceholder) {
		t.Errorf("the key line is not in the command:\n%s", got)
	}
	if _, err := Command(key); err != nil {
		t.Errorf("key without comment: %v", err)
	}

	// Anything that is not a plain key is refused: nothing can end the
	// quoted string or add options.
	for _, bad := range []string{
		"",
		key + " provenum'; rm -rf / #",
		key + " pro'venum",
		key + " provenum\nssh-ed25519 AAAA other",
		key + ` $(id)`,
		key + " a b",
		`command="sh" ` + key,
		`restrict,command="sudo /usr/bin/provenum-collect" ` + key,
		"ssh-rsa " + strings.Fields(key)[1],
		"ssh-ed25519 AAAA provenum", // the right shape, but no key
		"ssh-ed25519 " + strings.Fields(key)[1] + "x",
	} {
		if got, err := Command(bad); err == nil {
			t.Errorf("Command(%q) accepted:\n%s", bad, got)
		}
	}
}
