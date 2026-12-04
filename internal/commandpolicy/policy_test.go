package commandpolicy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPolicyValidation(t *testing.T) {
	t.Parallel()
	for _, input := range []string{`null`, `[]`, `{"allowed_commands":null}`, `{"allowed_commands":["*"]}`, `{"allowed_commands":["/usr/bin/curl"]}`, `{"allowed_commands":["CURL"]}`, `{"allowed_commands":["unknown"]}`, `{"allowed_commands":["curl","curl"]}`, `{"allowed_commands":[],"allowed_commands":["curl"]}`, `{"extra":true}`, `{} {}`, `{"allowed_commands":[1]}`} {
		t.Run(input, func(t *testing.T) { t.Parallel(); _, err := Parse(strings.NewReader(input)); require.Error(t, err) })
	}
	for _, input := range []string{`{}`, `{"allowed_commands":[]}`, `{"allowed_commands":["curl"]}`} {
		_, err := Parse(strings.NewReader(input))
		require.NoError(t, err)
	}
}

func TestSnapshot(t *testing.T) {
	t.Parallel()
	p, err := Parse(strings.NewReader(`{"allowed_commands":["curl"]}`))
	require.NoError(t, err)
	ctx := WithContext(context.Background(), p)
	require.NotContains(t, FromContext(ctx).DeniedCommands(), "curl")
	require.Contains(t, (Policy{}).DeniedCommands(), "curl")
	denied := p.DeniedCommands()
	denied[0] = "mutated"
	require.NotContains(t, p.DeniedCommands(), "mutated")
	require.Contains(t, p.DeniedCommands(), "wget")
}

func TestUntrustedFileFailsClosed(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"allowed_commands":["curl"]}`), 0o666))
	_, err := Load(path)
	require.Error(t, err)
	_, err = Load("policy.json")
	require.Error(t, err)
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	_, err = Load(link)
	require.Error(t, err)
}
