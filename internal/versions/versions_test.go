package versions

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
)

var (
	ctx = context.Background()
	ann = gitbackend.Identity{Name: "Ann", Email: "ann@xmlvault.invalid"}
)

type rig struct {
	git      *gitbackend.CLI
	pub, sec *Service
	doc      *domain.Document // état courant de référence
}

func setup(t *testing.T) *rig {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git indisponible")
	}
	root := t.TempDir()
	g, err := gitbackend.New(gitbackend.Config{
		RepoDir:   filepath.Join(root, "vault.git"),
		PublicDir: filepath.Join(root, "w", "public"),
		SecureDir: filepath.Join(root, "w", "secure"),
	})
	if err != nil {
		t.Fatal(err)
	}
	d, _ := domain.Parse(strings.NewReader(`<catalog><item sku="A"><name>x</name></item></catalog>`), domain.DefaultLimits())
	domain.Normalize(d, nil, nil, domain.OriginPublic, domain.NewUUID)
	seed, _ := domain.Marshal(d)
	if err := g.Init(ctx, seed); err != nil {
		t.Fatal(err)
	}
	pub, _ := New(g, gitbackend.BranchPublic)
	sec, _ := New(g, gitbackend.BranchSecure)
	return &rig{git: g, pub: pub, sec: sec, doc: d}
}

func (r *rig) commit(t *testing.T, branch string, doc *domain.Document, msg string) gitbackend.CommitInfo {
	t.Helper()
	data, err := domain.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	_, tip, err := r.git.ReadFile(ctx, branch)
	if err != nil {
		t.Fatal(err)
	}
	ci, err := r.git.Commit(ctx, branch, data, tip, msg, ann)
	if err != nil {
		t.Fatal(err)
	}
	return ci
}

func cloneDoc(t *testing.T, d *domain.Document) *domain.Document {
	t.Helper()
	b, _ := domain.Marshal(d)
	c, err := domain.Parse(strings.NewReader(string(b)), domain.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewValidates(t *testing.T) {
	r := setup(t)
	if _, err := New(r.git, "main"); err == nil {
		t.Fatal("branche inconnue acceptée")
	}
	if _, err := New(nil, "public"); err == nil {
		t.Fatal("repo nil accepté")
	}
}

func TestLogTagsAndDiff(t *testing.T) {
	r := setup(t)
	v1 := cloneDoc(t, r.doc)
	v1.Root.Children[0].Children[0].Text = "y"
	c1 := r.commit(t, "public", v1, "x -> y")
	v2 := cloneDoc(t, v1)
	v2.Root.Children = append(v2.Root.Children, &domain.Node{Name: "item", ID: domain.NewUUID(), Origin: domain.OriginPublic})
	c2 := r.commit(t, "public", v2, "ajout")

	log, err := r.pub.Log(ctx, 0, 10)
	if err != nil || len(log) != 3 || log[0].Hash != c2.Hash {
		t.Fatalf("%+v %v", log, err)
	}
	tag, err := r.pub.CreateTag(ctx, "v1", c1.Hash, "Première version", ann)
	if err != nil || tag.Commit != c1.Hash {
		t.Fatalf("%+v %v", tag, err)
	}
	if tags, _ := r.pub.Tags(ctx); len(tags) != 1 || tags[0].Name != "v1" {
		t.Fatalf("%+v", tags)
	}
	// diff entre hash et étiquette
	cs, err := r.pub.Diff(ctx, "v1", c2.Hash)
	if err != nil || len(cs) != 1 || cs[0].Kind != domain.Added {
		t.Fatalf("%+v %v", cs, err)
	}
	cs, err = r.pub.Diff(ctx, log[2].Hash, "v1")
	if err != nil || len(cs) != 1 || cs[0].Kind != domain.Modified || cs[0].New.Text != "y" {
		t.Fatalf("%+v %v", cs, err)
	}
	// étiquette d'étiquette
	if _, err := r.pub.CreateTag(ctx, "release", "v1", "", ann); err != nil {
		t.Fatal(err)
	}
	if h, _ := r.pub.Resolve(ctx, "release"); h != c1.Hash {
		t.Fatal(h)
	}
}

func TestResolveRejectsGarbage(t *testing.T) {
	r := setup(t)
	for _, ref := range []string{"", "HEAD", "../x", "--help", "a b", "secure", "inconnu", strings.Repeat("a", 39)} {
		if _, err := r.pub.Resolve(ctx, ref); !errors.Is(err, gitbackend.ErrNotFound) {
			t.Errorf("%q: %v", ref, err)
		}
	}
}

// Le service public ne peut ni lire, ni comparer, ni étiqueter un commit de secure,
// et la réponse est la même que pour un hash inexistant.
func TestPublicServiceCannotReachSecure(t *testing.T) {
	r := setup(t)
	sdoc := cloneDoc(t, r.doc)
	sdoc.Root.Children = append(sdoc.Root.Children, &domain.Node{Name: "confidentiel", ID: domain.NewUUID(), Origin: domain.OriginSecure, Text: "TOP-SECRET"})
	sec := r.commit(t, "secure", sdoc, "secure")
	if _, err := r.sec.CreateTag(ctx, "s1", sec.Hash, "", ann); err != nil {
		t.Fatal(err)
	}

	missing := strings.Repeat("c", 40)
	type call func(ref string) error
	calls := map[string]call{
		"Diff(from)": func(ref string) error { _, err := r.pub.Diff(ctx, ref, r.pubTip(t)); return err },
		"Diff(to)":   func(ref string) error { _, err := r.pub.Diff(ctx, r.pubTip(t), ref); return err },
		"CreateTag":  func(ref string) error { _, err := r.pub.CreateTag(ctx, "leak", ref, "", ann); return err },
		"Resolve+Diff par étiquette": func(string) error {
			_, err := r.pub.Diff(ctx, "s1", r.pubTip(t)) // l'étiquette s1 n'existe que côté secure
			return err
		},
	}
	for name, c := range calls {
		errSecret, errMissing := c(sec.Hash), c(missing)
		if name == "Resolve+Diff par étiquette" {
			errSecret, errMissing = c(""), c("")
			if !errors.Is(errSecret, gitbackend.ErrNotFound) {
				t.Errorf("%s: %v", name, errSecret)
			}
			continue
		}
		if !errors.Is(errSecret, gitbackend.ErrNotFound) || errSecret.Error() != errMissing.Error() {
			t.Errorf("%s: %v / %v", name, errSecret, errMissing)
		}
	}
	if tags, _ := r.pub.Tags(ctx); len(tags) != 0 {
		t.Fatalf("étiquette de secure visible côté public: %+v", tags)
	}
	log, _ := r.pub.Log(ctx, 0, 50)
	for _, c := range log {
		if c.Hash == sec.Hash || strings.Contains(c.Message, "secure") {
			t.Fatalf("commit secure visible côté public: %+v", c)
		}
	}
	if tags, _ := r.pub.Tags(ctx); len(tags) != 0 {
		t.Fatal("fuite")
	}
	// côté secure, tout fonctionne
	if cs, err := r.sec.Diff(ctx, "s1", sec.Hash); err != nil || len(cs) != 0 {
		t.Fatalf("%+v %v", cs, err)
	}
}

func (r *rig) pubTip(t *testing.T) string {
	t.Helper()
	_, tip, err := r.git.ReadFile(ctx, "public")
	if err != nil {
		t.Fatal(err)
	}
	return tip
}
