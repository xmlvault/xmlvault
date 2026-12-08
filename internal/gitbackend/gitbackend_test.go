package gitbackend

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var seed = []byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\n<catalog/>\n")

type env struct {
	cfg  Config
	root string
}

func newEnv(t *testing.T) env {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git indisponible")
	}
	root := t.TempDir()
	return env{root: root, cfg: Config{
		RepoDir:   filepath.Join(root, "vault.git"),
		PublicDir: filepath.Join(root, "work", "public"),
		SecureDir: filepath.Join(root, "work", "secure"),
		Timeout:   30 * time.Second,
	}}
}

func (e env) backend(t *testing.T) *CLI {
	t.Helper()
	b, err := New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (e env) initialized(t *testing.T) *CLI {
	t.Helper()
	b := e.backend(t)
	if err := b.Init(context.Background(), seed); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return b
}

// git exécute git comme le ferait un attaquant ou un opérateur, hors du backend.
func git(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestInitCreatesLayout(t *testing.T) {
	e := newEnv(t)
	e.initialized(t)

	for dir, branch := range map[string]string{e.cfg.PublicDir: "public", e.cfg.SecureDir: "secure"} {
		if got := git(t, "-C", dir, "symbolic-ref", "HEAD"); got != "refs/heads/"+branch {
			t.Errorf("%s: HEAD = %s", dir, got)
		}
		data, err := os.ReadFile(filepath.Join(dir, "data.xml"))
		if err != nil || string(data) != string(seed) {
			t.Errorf("%s/data.xml = %q, %v", dir, data, err)
		}
	}
	if a, b := git(t, "--git-dir", e.cfg.RepoDir, "rev-parse", "public"), git(t, "--git-dir", e.cfg.RepoDir, "rev-parse", "secure"); a != b {
		t.Errorf("public et secure devraient partir du même commit: %s %s", a, b)
	}
	if fi, err := os.Stat(e.cfg.RepoDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("dépôt: %v %v", fi, err)
	}
	if out := git(t, "--git-dir", e.cfg.RepoDir, "worktree", "list", "--porcelain"); strings.Count(out, "locked") != 2 {
		t.Errorf("worktrees non verrouillés:\n%s", out)
	}
}

func TestInitIdempotent(t *testing.T) {
	e := newEnv(t)
	e.initialized(t)
	before := git(t, "--git-dir", e.cfg.RepoDir, "rev-parse", "public")
	b := e.backend(t)
	if err := b.Init(context.Background(), []byte("<autre/>")); err != nil {
		t.Fatalf("second Init: %v", err)
	}
	if after := git(t, "--git-dir", e.cfg.RepoDir, "rev-parse", "public"); after != before {
		t.Fatal("le second Init a modifié le dépôt")
	}
}

func TestInitRequiresSeed(t *testing.T) {
	e := newEnv(t)
	if err := e.backend(t).Init(context.Background(), nil); err == nil {
		t.Fatal("data.xml initial obligatoire")
	}
	if _, err := os.Stat(e.cfg.RepoDir); err == nil {
		t.Fatal("rien ne doit être créé sans seed")
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	e := newEnv(t)
	bad := []Config{
		{},
		{RepoDir: "rel", PublicDir: e.cfg.PublicDir, SecureDir: e.cfg.SecureDir},
		{RepoDir: e.cfg.RepoDir, PublicDir: e.cfg.PublicDir, SecureDir: e.cfg.PublicDir},
		{RepoDir: e.cfg.RepoDir, PublicDir: filepath.Join(e.cfg.RepoDir, "p"), SecureDir: e.cfg.SecureDir},
		{RepoDir: e.cfg.RepoDir, PublicDir: e.cfg.PublicDir, SecureDir: filepath.Join(e.cfg.PublicDir, "s")},
	}
	for i, c := range bad {
		if _, err := New(c); err == nil {
			t.Errorf("config %d acceptée", i)
		}
	}
}

func TestVerifyOK(t *testing.T) {
	e := newEnv(t)
	if err := e.initialized(t).Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyBeforeInit(t *testing.T) {
	e := newEnv(t)
	if err := e.backend(t).Verify(context.Background()); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("err = %v", err)
	}
}

func TestDriftDetected(t *testing.T) {
	cases := map[string]func(t *testing.T, e env){
		"detach HEAD public": func(t *testing.T, e env) {
			git(t, "-C", e.cfg.PublicDir, "checkout", "--detach")
		},
		"switch -c autre branche (secure)": func(t *testing.T, e env) {
			git(t, "-C", e.cfg.SecureDir, "switch", "-c", "autre")
		},
		"HEAD réécrit à la main": func(t *testing.T, e env) {
			matches, _ := filepath.Glob(filepath.Join(e.cfg.RepoDir, "worktrees", "*", "HEAD"))
			if len(matches) != 2 {
				t.Fatalf("HEAD admin: %v", matches)
			}
			for _, m := range matches {
				if err := os.WriteFile(m, []byte("ref: refs/heads/public\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		},
		"dossier worktree supprimé": func(t *testing.T, e env) {
			if err := os.RemoveAll(e.cfg.SecureDir); err != nil {
				t.Fatal(err)
			}
		},
		"worktree supplémentaire": func(t *testing.T, e env) {
			git(t, "--git-dir", e.cfg.RepoDir, "worktree", "add", "-b", "x", filepath.Join(e.root, "extra"))
		},
		"verrou retiré": func(t *testing.T, e env) {
			git(t, "--git-dir", e.cfg.RepoDir, "worktree", "unlock", e.cfg.PublicDir)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			var violations int
			e.cfg.OnViolation = func(error) { violations++ }
			b := e.initialized(t)
			mutate(t, e)
			err := b.Verify(context.Background())
			if !errors.Is(err, ErrBranchDrift) {
				t.Fatalf("err = %v, attendu ErrBranchDrift", err)
			}
			if violations != 1 {
				t.Fatalf("OnViolation appelé %d fois", violations)
			}
		})
	}
}

// Test d'acceptation : le HEAD d'un dossier ne doit jamais changer.
func TestHeadStaysBound(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	for dir, want := range map[string]string{e.cfg.PublicDir: "refs/heads/public", e.cfg.SecureDir: "refs/heads/secure"} {
		if got := git(t, "-C", dir, "symbolic-ref", "HEAD"); got != want {
			t.Fatalf("%s: %s != %s", dir, got, want)
		}
	}
	if err := b.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestHooksNeverRun(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	marker := filepath.Join(e.root, "hook-ran")
	hook := "#!/bin/sh\ntouch " + marker + "\n"
	if err := os.MkdirAll(filepath.Join(e.cfg.RepoDir, "hooks"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"reference-transaction", "post-checkout", "pre-commit"} {
		if err := os.WriteFile(filepath.Join(e.cfg.RepoDir, "hooks", h), []byte(hook), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.run(context.Background(), nil, "update-ref", "refs/heads/public", "refs/heads/public"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("un hook a été exécuté")
	}
}

func TestRunTimeout(t *testing.T) {
	e := newEnv(t)
	e.cfg.Timeout = time.Nanosecond
	b := e.backend(t)
	if err := b.Init(context.Background(), seed); err == nil {
		t.Fatal("timeout attendu")
	}
}

func TestReadFile(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	for _, br := range []string{BranchPublic, BranchSecure} {
		data, commit, err := b.ReadFile(context.Background(), br)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != string(seed) {
			t.Fatalf("%s: contenu %q (octets exacts attendus)", br, data)
		}
		if want := git(t, "--git-dir", e.cfg.RepoDir, "rev-parse", br); commit != want {
			t.Fatalf("%s: commit %s != %s", br, commit, want)
		}
	}
}

func TestReadFileIgnoresWorktreeContent(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	if err := os.WriteFile(filepath.Join(e.cfg.PublicDir, DataFile), []byte("<hostile/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, _, err := b.ReadFile(context.Background(), BranchPublic)
	if err != nil || string(data) != string(seed) {
		t.Fatalf("%q %v", data, err)
	}
}

func TestReadFileRejectsUnknownBranch(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	for _, br := range []string{"", "main", "public;rm", "refs/heads/public", "--help"} {
		if _, _, err := b.ReadFile(context.Background(), br); err == nil {
			t.Errorf("branche %q acceptée", br)
		}
	}
}

func TestReadFileGuarded(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	git(t, "-C", e.cfg.SecureDir, "checkout", "--detach")
	if _, _, err := b.ReadFile(context.Background(), BranchSecure); !errors.Is(err, ErrBranchDrift) {
		t.Fatalf("err = %v", err)
	}
}
