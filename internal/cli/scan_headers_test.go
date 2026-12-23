package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoginHeaderFlags(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "urls.txt")
	os.WriteFile(list, []byte("http://127.0.0.1:1\n"), 0o600)
	badFile := filepath.Join(dir, "headers.txt")
	os.WriteFile(badFile, []byte("# ok\nhunter2\n"), 0o600)

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--list", list, "--cookie", "s=hunter2"}, "single URL target"},
		{[]string{"--repo", dir, "--header", "X: hunter2"}, "single URL target"},
		{[]string{"http://127.0.0.1:1", "--header", "hunter2"}, "header 1 is not in the form"},
		{[]string{"http://127.0.0.1:1", "--header-file", badFile}, "header 1 is not in the form"},
	} {
		code, _, msg := scanRepo(t, c.args...)
		if code != ExitError || !strings.Contains(msg, c.want) || strings.Contains(msg, "hunter2") {
			t.Errorf("%v: exit %d, stderr %q", c.args, code, msg)
		}
	}
}
