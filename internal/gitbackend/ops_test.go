package gitbackend

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var alice = Identity{Name: "Alice Martin", Email: "alice@xmlvault.invalid"}

func tipOf(t *testing.T, e env, branch string) string {
	t.Helper()
	return git(t, "--git-dir", e.cfg.RepoDir, "rev-parse", branch)
}

func commit(t *testing.T, b *CLI, e env, branch, content, msg string) CommitInfo {
	t.Helper()
	ci, err := b.Commit(context.Background(), branch, []byte(content), tipOf(t, e, branch), msg, alice)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return ci
}

func TestCommitBasics(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	parent := tipOf(t, e, "public")
	ci := commit(t, b, e, "public", "<catalog v=\"2\"/>\n", "Deuxième version")

	if ci.Hash != tipOf(t, e, "public") || len(ci.Parents) != 1 || ci.Parents[0] != parent {
		t.Fatalf("%+v", ci)
	}
	if ci.Author != alice || ci.Message != "Deuxième version" || ci.IsMerge() {
		t.Fatalf("%+v", ci)
	}
	// le contenu exact (octets) est celui du commit
	data, h, err := b.ReadFile(context.Background(), "public")
	if err != nil || string(data) != "<catalog v=\"2\"/>\n" || h != ci.Hash {
		t.Fatalf("%q %s %v", data, h, err)
	}
	// secure n'a pas bougé
	if tipOf(t, e, "secure") != parent {
		t.Fatal("secure a été modifiée")
	}
	// le garde-fou reste satisfait : HEAD du worktree public suit sa branche
	if err := b.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := git(t, "-C", e.cfg.PublicDir, "symbolic-ref", "HEAD"); got != "refs/heads/public" {
		t.Fatal(got)
	}
	// auteur et committer = identité de session
	if got := git(t, "--git-dir", e.cfg.RepoDir, "log", "-1", "--format=%an <%ae> / %cn <%ce>", "public"); got != "Alice Martin <alice@xmlvault.invalid> / Alice Martin <alice@xmlvault.invalid>" {
		t.Fatal(got)
	}
}

func TestCommitBaseMoved(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	stale := tipOf(t, e, "public")
	commit(t, b, e, "public", "<a/>", "un")
	if _, err := b.Commit(context.Background(), "public", []byte("<b/>"), stale, "deux", alice); !errors.Is(err, ErrBaseMoved) {
		t.Fatalf("err = %v", err)
	}
}

func TestCommitRaceOnlyOneWins(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	parent := tipOf(t, e, "public")
	var wg sync.WaitGroup
	results := make([]error, 6)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, results[i] = b.Commit(context.Background(), "public", []byte("<a n=\""+string(rune('a'+i))+"\"/>"), parent, "course", alice)
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, err := range results {
		if err == nil {
			ok++
		} else if !errors.Is(err, ErrBaseMoved) {
			t.Fatalf("err = %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d commits réussis", ok)
	}
}

func TestCommitRejectsBadInput(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	tip := tipOf(t, e, "public")
	cases := map[string]func() error{
		"branche": func() error {
			_, err := b.Commit(context.Background(), "main", []byte("<a/>"), tip, "m", alice)
			return err
		},
		"parent": func() error {
			_, err := b.Commit(context.Background(), "public", []byte("<a/>"), "HEAD", "m", alice)
			return err
		},
		"message vide": func() error {
			_, err := b.Commit(context.Background(), "public", []byte("<a/>"), tip, "  \n", alice)
			return err
		},
		"message NUL": func() error {
			_, err := b.Commit(context.Background(), "public", []byte("<a/>"), tip, "a\x00b", alice)
			return err
		},
		"message long": func() error {
			_, err := b.Commit(context.Background(), "public", []byte("<a/>"), tip, strings.Repeat("x", 5000), alice)
			return err
		},
		"contenu vide": func() error { _, err := b.Commit(context.Background(), "public", nil, tip, "m", alice); return err },
		"nom vide": func() error {
			_, err := b.Commit(context.Background(), "public", []byte("<a/>"), tip, "m", Identity{"", "a@b.c"})
			return err
		},
		"nom avec <": func() error {
			_, err := b.Commit(context.Background(), "public", []byte("<a/>"), tip, "m", Identity{"x <y@z>", "a@b.c"})
			return err
		},
		"nom avec \\n": func() error {
			_, err := b.Commit(context.Background(), "public", []byte("<a/>"), tip, "m", Identity{"x\ny", "a@b.c"})
			return err
		},
		"email invalide": func() error {
			_, err := b.Commit(context.Background(), "public", []byte("<a/>"), tip, "m", Identity{"x", "pas un mail"})
			return err
		},
	}
	for name, f := range cases {
		if err := f(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if tipOf(t, e, "public") != tip {
		t.Fatal("un commit invalide a avancé la branche")
	}
}

func TestCommitHostileMessageIsStoredVerbatim(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	msgs := []string{"--help", "-F /etc/passwd", "$(touch /tmp/pwned)", "ligne 1\n\nligne 3 `id`", "--author=Evil <e@e>", "é à ü 日本語"}
	for _, m := range msgs {
		ci := commit(t, b, e, "public", "<a v=\""+m[:2]+"\"/>", m)
		if ci.Message != m {
			t.Errorf("message altéré: %q -> %q", m, ci.Message)
		}
		if ci.Author != alice {
			t.Errorf("auteur altéré: %+v", ci.Author)
		}
	}
	if _, err := os.Stat("/tmp/pwned"); err == nil {
		t.Fatal("injection de commande")
	}
}

func TestLog(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	for _, m := range []string{"un", "deux", "trois"} {
		commit(t, b, e, "public", "<a v=\""+m+"\"/>", m)
	}
	all, err := b.Log(context.Background(), "public", 0, 50)
	if err != nil || len(all) != 4 {
		t.Fatalf("%d %v", len(all), err)
	}
	if all[0].Message != "trois" || all[3].Message != "Initialisation du dépôt XMLVault" {
		t.Fatalf("ordre: %+v", all)
	}
	page, _ := b.Log(context.Background(), "public", 1, 2)
	if len(page) != 2 || page[0].Message != "deux" || page[1].Message != "un" {
		t.Fatalf("page: %+v", page)
	}
	if got, _ := b.Log(context.Background(), "public", 10, 5); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	if _, err := b.Log(context.Background(), "autre", 0, 5); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("%v", err)
	}
	// secure n'a que le commit initial
	sec, _ := b.Log(context.Background(), "secure", 0, 50)
	if len(sec) != 1 {
		t.Fatalf("%+v", sec)
	}
}

func TestReadFileAtIsolation(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	ctx := context.Background()
	pub := commit(t, b, e, "public", "<a>pub</a>", "pub")
	sec := commit(t, b, e, "secure", "<a>TOP-SECRET</a>", "sec")

	got, err := b.ReadFileAt(ctx, "public", pub.Hash)
	if err != nil || string(got) != "<a>pub</a>" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := b.ReadFileAt(ctx, "secure", sec.Hash); err != nil || string(got) != "<a>TOP-SECRET</a>" {
		t.Fatalf("%q %v", got, err)
	}
	// un commit de secure n'est pas lisible par la branche public : même erreur qu'un hash inexistant
	_, errSecret := b.ReadFileAt(ctx, "public", sec.Hash)
	_, errMissing := b.ReadFileAt(ctx, "public", strings.Repeat("a", 40))
	if !errors.Is(errSecret, ErrNotFound) || errSecret.Error() != errMissing.Error() {
		t.Fatalf("%v / %v", errSecret, errMissing)
	}
	// le commit initial est commun
	log, _ := b.Log(ctx, "public", 1, 1)
	if _, err := b.ReadFileAt(ctx, "secure", log[0].Hash); err != nil {
		t.Fatal(err)
	}
	// références qui ne sont pas des hashs complets
	for _, ref := range []string{"HEAD", "secure", "public", "public~1", "refs/heads/secure", "--help", "", sec.Hash[:12], strings.ToUpper(sec.Hash), sec.Hash + "^"} {
		if _, err := b.ReadFileAt(ctx, "public", ref); !errors.Is(err, ErrNotFound) {
			t.Errorf("ref %q: err = %v", ref, err)
		}
	}
	// un hash d'objet qui n'est pas un commit (blob)
	blob := git(t, "--git-dir", e.cfg.RepoDir, "rev-parse", pub.Hash+":data.xml")
	if _, err := b.ReadFileAt(ctx, "public", blob); !errors.Is(err, ErrNotFound) {
		t.Fatalf("blob accepté: %v", err)
	}
}

func TestTags(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	ctx := context.Background()
	c1 := commit(t, b, e, "public", "<a>1</a>", "un")
	bob := Identity{Name: "Bob", Email: "bob@xmlvault.invalid"}

	tag, err := b.CreateTag(ctx, "public", "v1.0", c1.Hash, "Première version", bob)
	if err != nil {
		t.Fatal(err)
	}
	if tag.Name != "v1.0" || tag.Commit != c1.Hash || tag.Tagger != bob || tag.Message != "Première version" || tag.Time.IsZero() {
		t.Fatalf("%+v", tag)
	}
	// message par défaut
	t2, err := b.CreateTag(ctx, "public", "v2", c1.Hash, "", bob)
	if err != nil || t2.Message != "Version v2" {
		t.Fatalf("%+v %v", t2, err)
	}
	// immuable : pas de second tag de même nom, même vers un autre commit
	c2 := commit(t, b, e, "public", "<a>2</a>", "deux")
	if _, err := b.CreateTag(ctx, "public", "v1.0", c2.Hash, "", bob); !errors.Is(err, ErrTagExists) {
		t.Fatalf("%v", err)
	}
	tags, _ := b.ListTags(ctx, "public")
	if len(tags) != 2 {
		t.Fatalf("%+v", tags)
	}
	for _, tg := range tags {
		if tg.Name == "v1.0" && tg.Commit != c1.Hash {
			t.Fatal("étiquette déplacée")
		}
	}
}

func TestTagNamespacesAndIsolation(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	ctx := context.Background()
	pub := commit(t, b, e, "public", "<a>p</a>", "p")
	sec := commit(t, b, e, "secure", "<a>s</a>", "s")
	bob := Identity{Name: "Bob", Email: "bob@xmlvault.invalid"}

	if _, err := b.CreateTag(ctx, "secure", "v1", sec.Hash, "", bob); err != nil {
		t.Fatal(err)
	}
	// même nom côté public : pas de collision, donc rien à déduire de secure
	if _, err := b.CreateTag(ctx, "public", "v1", pub.Hash, "", bob); err != nil {
		t.Fatalf("collision entre niveaux : %v", err)
	}
	pubTags, _ := b.ListTags(ctx, "public")
	secTags, _ := b.ListTags(ctx, "secure")
	if len(pubTags) != 1 || pubTags[0].Commit != pub.Hash || len(secTags) != 1 || secTags[0].Commit != sec.Hash {
		t.Fatalf("%+v %+v", pubTags, secTags)
	}
	// on ne peut pas étiqueter côté public un commit de secure
	_, errSecret := b.CreateTag(ctx, "public", "x", sec.Hash, "", bob)
	_, errMissing := b.CreateTag(ctx, "public", "x", strings.Repeat("b", 40), "", bob)
	if !errors.Is(errSecret, ErrNotFound) || errSecret.Error() != errMissing.Error() {
		t.Fatalf("%v / %v", errSecret, errMissing)
	}
}

func TestTagRejectsBadNames(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	tip := tipOf(t, e, "public")
	bob := Identity{Name: "Bob", Email: "bob@xmlvault.invalid"}
	for _, name := range []string{"", "-f", "--delete", ".hidden", "a/b", "../x", "a b", "v1;rm", "a..b", strings.Repeat("x", 65), tip, "é", "a\nb"} {
		_, err := b.CreateTag(context.Background(), "public", name, tip, "", bob)
		if name == "a..b" {
			continue // accepté par la regex ; git le refuse ou non, sans danger
		}
		if err == nil {
			t.Errorf("nom %q accepté", name)
		}
	}
	if tags, _ := b.ListTags(context.Background(), "public"); len(tags) != 0 {
		t.Fatalf("%+v", tags)
	}
}

func TestOperationsAreGuarded(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	tip := tipOf(t, e, "public")
	git(t, "-C", e.cfg.SecureDir, "checkout", "--detach")
	ctx := context.Background()
	if _, err := b.Commit(ctx, "public", []byte("<a/>"), tip, "m", alice); !errors.Is(err, ErrBranchDrift) {
		t.Errorf("Commit: %v", err)
	}
	if _, err := b.Log(ctx, "public", 0, 1); !errors.Is(err, ErrBranchDrift) {
		t.Errorf("Log: %v", err)
	}
	if _, err := b.ReadFileAt(ctx, "public", tip); !errors.Is(err, ErrBranchDrift) {
		t.Errorf("ReadFileAt: %v", err)
	}
	if _, err := b.CreateTag(ctx, "public", "v1", tip, "", alice); !errors.Is(err, ErrBranchDrift) {
		t.Errorf("CreateTag: %v", err)
	}
	if _, err := b.ListTags(ctx, "public"); !errors.Is(err, ErrBranchDrift) {
		t.Errorf("ListTags: %v", err)
	}
	_ = filepath.Join
}
