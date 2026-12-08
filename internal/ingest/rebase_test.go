package ingest

import (
	"bytes"
	"strings"
	"testing"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
)

// upstream simule l'effet d'une fusion de l'orchestrateur : la branche secure
// avance avec un contenu public modifié.
func (f *fixture) upstream(t *testing.T, branch string, mutate func(*domain.Document)) {
	t.Helper()
	d := parse(t, f.tip(t, branch))
	mutate(d)
	f.commitTo(t, branch, d)
}

func (f *fixture) auditCount(action string) int {
	n := 0
	for _, a := range f.actions() {
		if a == action {
			n++
		}
	}
	return n
}

func TestAdoptsNewBaseWhenFileUntouched(t *testing.T) {
	for _, lvl := range []struct {
		name, branch, dir string
		svc               func(*fixture) *Service
	}{
		{"secure", "secure", "sec", func(f *fixture) *Service { return f.sec }},
		{"public", "public", "pub", func(f *fixture) *Service { return f.pub }},
	} {
		t.Run(lvl.name, func(t *testing.T) {
			f := newFixture(t)
			dir := f.cfg.SecureDir
			if lvl.dir == "pub" {
				dir = f.cfg.PublicDir
			}
			s := lvl.svc(f)
			f.ingest(t, s)
			f.upstream(t, lvl.branch, func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "x-amont" })
			p := f.ingest(t, s)
			if p.Status != StatusClean || len(p.Changes) != 0 {
				t.Fatalf("%+v", p)
			}
			if !bytes.Equal(f.read(t, dir), f.tip(t, lvl.branch)) || !strings.Contains(string(f.read(t, dir)), "x-amont") {
				t.Fatalf("nouvelle base non adoptée:\n%s", f.read(t, dir))
			}
			if len(f.actions()) != 0 {
				t.Fatalf("audit inattendu: %v", f.actions())
			}
		})
	}
}

func TestRebaseKeepsPendingSecureEdits(t *testing.T) {
	f := newFixture(t)
	f.edit(t, f.cfg.SecureDir, "</catalog>", "<note>ma note</note></catalog>")
	if p := f.ingest(t, f.sec); p.Status != StatusPending {
		t.Fatalf("%+v", p)
	}
	f.upstream(t, "secure", func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "x-amont" })

	p := f.ingest(t, f.sec)
	got := string(f.read(t, f.cfg.SecureDir))
	if !strings.Contains(got, "ma note") || !strings.Contains(got, "x-amont") {
		t.Fatalf("rebase incorrect:\n%s", got)
	}
	if p.Status != StatusPending || len(p.Changes) != 1 || p.Changes[0].Kind != domain.Added || p.Changes[0].New.Name != "note" {
		t.Fatalf("%+v", p.Changes)
	}
	if len(f.actions()) != 0 {
		t.Fatalf("le rebase ne doit rien auditer: %v", f.actions())
	}
	// la note est validable en commit sur la nouvelle base
	if _, err := f.sec.Commit(ctx, CommitRequest{ExpectedFileHash: p.FileHash, Message: "ma note", Author: carol}); err != nil {
		t.Fatal(err)
	}
	if s := string(f.tip(t, "secure")); !strings.Contains(s, "ma note") || !strings.Contains(s, "x-amont") {
		t.Fatalf("commit incorrect:\n%s", s)
	}
}

func TestRebaseDoesNotResurrectDeletedPublicNode(t *testing.T) {
	f := newFixture(t)
	// note en attente sous le second item
	f.edit(t, f.cfg.SecureDir, "  </item>\n</catalog>", "    <note>n</note>\n  </item>\n</catalog>")
	f.ingest(t, f.sec)
	// en amont, le premier item (public, sans enfant secure) est supprimé
	f.upstream(t, "secure", func(d *domain.Document) { d.Root.Children = d.Root.Children[1:] })

	p := f.ingest(t, f.sec)
	got := string(f.read(t, f.cfg.SecureDir))
	if strings.Contains(got, `sku="A"`) || strings.Contains(got, ">x<") {
		t.Fatalf("le nœud supprimé en amont est revenu:\n%s", got)
	}
	if len(p.Changes) != 1 || p.Changes[0].New.Name != "note" || p.Changes[0].New.Origin != domain.OriginSecure {
		t.Fatalf("%+v", p.Changes)
	}
	if len(f.actions()) != 0 {
		t.Fatalf("%v", f.actions())
	}
}

func TestRebaseReattachesOrphanedPendingNode(t *testing.T) {
	f := newFixture(t)
	f.edit(t, f.cfg.SecureDir, "</item>", "<note>orpheline</note></item>") // sous le premier item
	f.ingest(t, f.sec)
	f.upstream(t, "secure", func(d *domain.Document) { d.Root.Children = d.Root.Children[1:] })

	p := f.ingest(t, f.sec)
	got := parse(t, f.read(t, f.cfg.SecureDir))
	var note *domain.Node
	for _, c := range got.Root.Children {
		if c.Name == "note" {
			note = c
		}
	}
	if note == nil || note.Text != "orpheline" || note.Origin != domain.OriginSecure {
		t.Fatalf("note non rattachée à la racine:\n%s", f.read(t, f.cfg.SecureDir))
	}
	if len(p.Changes) != 1 || f.auditCount(audit.ActionOrphanReattached) != 1 {
		t.Fatalf("%+v %v", p.Changes, f.actions())
	}
}

func TestRebaseStillAuditsRealViolations(t *testing.T) {
	f := newFixture(t)
	f.ingest(t, f.sec)
	// l'utilisateur modifie un nœud public ET la branche avance, avant tout passage
	f.edit(t, f.cfg.SecureDir, ">y<", ">piraté<")
	f.upstream(t, "secure", func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "x-amont" })

	p := f.ingest(t, f.sec)
	got := string(f.read(t, f.cfg.SecureDir))
	if strings.Contains(got, "piraté") || !strings.Contains(got, "x-amont") || !strings.Contains(got, ">y<") {
		t.Fatalf("%s", got)
	}
	if p.Status != StatusClean || f.auditCount(audit.ActionChangeReverted) != 1 {
		t.Fatalf("%+v %v", p, f.actions())
	}
}

func TestOnCommitHook(t *testing.T) {
	f := newFixture(t)
	var got []string
	s, err := New(Config{Level: domain.OriginPublic, Dir: f.cfg.PublicDir, Branch: "public", Git: f.git, Validator: f.val,
		OnCommit: func(ci gitbackend.CommitInfo) { got = append(got, ci.Message) }})
	if err != nil {
		t.Fatal(err)
	}
	f.edit(t, f.cfg.PublicDir, ">x<", ">v1<")
	p := f.ingest(t, s)
	c1, err := s.Commit(ctx, CommitRequest{ExpectedFileHash: p.FileHash, Message: "v1", Author: carol})
	if err != nil {
		t.Fatal(err)
	}
	f.edit(t, f.cfg.PublicDir, ">v1<", ">v2<")
	p = f.ingest(t, s)
	if _, err := s.Commit(ctx, CommitRequest{ExpectedFileHash: p.FileHash, Message: "v2", Author: carol}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Restore(ctx, RestoreRequest{Version: c1.Hash, Label: "v1", Author: carol}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "|") != "v1|v2|Restauration de la version v1" {
		t.Fatalf("%v", got)
	}
	// un commit refusé ne déclenche rien
	if _, err := s.Commit(ctx, CommitRequest{ExpectedFileHash: "x", Message: "m", Author: carol}); err == nil || len(got) != 3 {
		t.Fatalf("%v %v", err, got)
	}
}
