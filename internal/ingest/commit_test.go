package ingest

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
)

var carol = gitbackend.Identity{Name: "Carol Durand", Email: "carol@xmlvault.invalid"}

func (f *fixture) edit(t *testing.T, dir, old, new string) {
	t.Helper()
	b := f.read(t, dir)
	if !bytes.Contains(b, []byte(old)) {
		t.Fatalf("%q absent de:\n%s", old, b)
	}
	f.write(t, dir, strings.Replace(string(b), old, new, 1))
}

func (f *fixture) commit(t *testing.T, s *Service, msg string) gitbackend.CommitInfo {
	t.Helper()
	p := f.ingest(t, s)
	ci, err := s.Commit(ctx, CommitRequest{ExpectedFileHash: p.FileHash, Message: msg, Author: carol})
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return ci
}

func (f *fixture) tip(t *testing.T, branch string) []byte {
	t.Helper()
	b, _, err := f.git.ReadFile(ctx, branch)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCommitFlow(t *testing.T) {
	f := newFixture(t)
	f.edit(t, f.cfg.PublicDir, "</catalog>", `<item sku="C"><name>z</name></item></catalog>`)
	p := f.ingest(t, f.pub)
	if p.Status != StatusPending {
		t.Fatalf("%+v", p)
	}
	ci, err := f.pub.Commit(ctx, CommitRequest{ExpectedFileHash: p.FileHash, Message: "Ajout de l'item C", Author: carol})
	if err != nil {
		t.Fatal(err)
	}
	if ci.Author != carol || ci.Message != "Ajout de l'item C" || len(ci.Parents) != 1 || ci.Parents[0] != p.BaseCommit {
		t.Fatalf("%+v", ci)
	}
	// le fichier local est la forme canonique committée
	if !bytes.Equal(f.read(t, f.cfg.PublicDir), f.tip(t, "public")) {
		t.Fatal("le fichier local diffère du commit")
	}
	after := f.pub.Pending()
	if after.Status != StatusClean || after.BaseCommit != ci.Hash {
		t.Fatalf("%+v", after)
	}
	// stable après coup (pas de boucle, pas de modification fantôme)
	if p2 := f.ingest(t, f.pub); p2.Status != StatusClean || p2.BaseCommit != ci.Hash {
		t.Fatalf("%+v", p2)
	}
	if _, err := f.pub.Commit(ctx, CommitRequest{ExpectedFileHash: after.FileHash, Message: "x", Author: carol}); !errors.Is(err, ErrNothingToCommit) {
		t.Fatalf("%v", err)
	}
	// secure n'a pas bougé
	if !bytes.Equal(f.tip(t, "secure"), f.seed) {
		t.Fatal("secure modifiée par un commit public")
	}
}

func TestCommitCanonicalizesUserFormatting(t *testing.T) {
	f := newFixture(t)
	f.edit(t, f.cfg.PublicDir, ">x<", ">x2<")
	f.write(t, f.cfg.PublicDir, string(f.read(t, f.cfg.PublicDir))+"\n\n\n")
	f.commit(t, f.pub, "mise en forme")
	if got := f.read(t, f.cfg.PublicDir); bytes.HasSuffix(got, []byte("\n\n")) || !bytes.Equal(got, f.tip(t, "public")) {
		t.Fatalf("%q", got)
	}
}

func TestCommitStaleAndInvalidStates(t *testing.T) {
	f := newFixture(t)
	f.edit(t, f.cfg.PublicDir, ">x<", ">x2<")
	p := f.ingest(t, f.pub)
	f.edit(t, f.cfg.PublicDir, ">x2<", ">x3<") // l'utilisateur a encore modifié depuis l'affichage
	for _, h := range []string{p.FileHash, ""} {
		if _, err := f.pub.Commit(ctx, CommitRequest{ExpectedFileHash: h, Message: "m", Author: carol}); !errors.Is(err, ErrStale) {
			t.Fatalf("hash %q: %v", h, err)
		}
	}
	if !bytes.Equal(f.tip(t, "public"), f.seed) {
		t.Fatal("un commit périmé a avancé la branche")
	}
	// fichier invalide : rien n'est committable
	f.write(t, f.cfg.PublicDir, "<catalog><oups></catalog>")
	p2 := f.ingest(t, f.pub)
	if _, err := f.pub.Commit(ctx, CommitRequest{ExpectedFileHash: p2.FileHash, Message: "m", Author: carol}); !errors.Is(err, ErrRejected) {
		t.Fatalf("%v", err)
	}
}

func TestCommitRejectsBadMessageWithoutSideEffects(t *testing.T) {
	f := newFixture(t)
	f.edit(t, f.cfg.PublicDir, ">x<", ">x2<")
	p := f.ingest(t, f.pub)
	for _, msg := range []string{"", "  ", "a\x00b"} {
		if _, err := f.pub.Commit(ctx, CommitRequest{ExpectedFileHash: p.FileHash, Message: msg, Author: carol}); !errors.Is(err, gitbackend.ErrInvalidInput) {
			t.Fatalf("%q: %v", msg, err)
		}
	}
	if got := f.pub.Pending(); got.Status != StatusPending {
		t.Fatalf("%+v", got)
	}
	// la modification en attente est toujours validable
	if _, err := f.pub.Commit(ctx, CommitRequest{ExpectedFileHash: f.pub.Pending().FileHash, Message: "ok", Author: carol}); err != nil {
		t.Fatal(err)
	}
}

type movedRepo struct{ *gitbackend.CLI }

func (movedRepo) Commit(_ context.Context, _ string, _ []byte, _, _ string, _ gitbackend.Identity) (gitbackend.CommitInfo, error) {
	return gitbackend.CommitInfo{}, gitbackend.ErrBaseMoved
}

func TestCommitBaseMovedIsReported(t *testing.T) {
	f := newFixture(t)
	s, err := New(Config{Level: domain.OriginPublic, Dir: f.cfg.PublicDir, Branch: "public", Git: movedRepo{f.git}, Validator: f.val})
	if err != nil {
		t.Fatal(err)
	}
	f.edit(t, f.cfg.PublicDir, ">x<", ">x2<")
	p := f.ingest(t, s)
	if _, err := s.Commit(ctx, CommitRequest{ExpectedFileHash: p.FileHash, Message: "m", Author: carol}); !errors.Is(err, gitbackend.ErrBaseMoved) {
		t.Fatalf("%v", err)
	}
	if string(f.read(t, f.cfg.PublicDir)) == "" || !strings.Contains(string(f.read(t, f.cfg.PublicDir)), "x2") {
		t.Fatal("le fichier de l'utilisateur ne doit pas être touché")
	}
}

// L'utilisateur enregistre pendant que le serveur commit : son fichier est préservé.
func TestCommitDoesNotClobberConcurrentEdit(t *testing.T) {
	f := newFixture(t)
	f.edit(t, f.cfg.PublicDir, ">x<", ">x2<")
	p := f.ingest(t, f.pub)
	f.pub.beforeWrite = func() {
		f.pub.beforeWrite = nil
		f.edit(t, f.cfg.PublicDir, ">x2<", ">x3-plus-recent<")
	}
	ci, err := f.pub.Commit(ctx, CommitRequest{ExpectedFileHash: p.FileHash, Message: "m", Author: carol})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(f.read(t, f.cfg.PublicDir)), "x3-plus-recent") {
		t.Fatal("l'enregistrement concurrent a été écrasé")
	}
	if got := f.pub.Pending(); got.Status != StatusPending || got.BaseCommit != ci.Hash || len(got.Changes) != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestNormalizationWriteDoesNotClobberConcurrentEdit(t *testing.T) {
	f := newFixture(t)
	f.edit(t, f.cfg.PublicDir, "</catalog>", `<item sku="N"/></catalog>`) // nécessite une normalisation (ids)
	f.pub.beforeWrite = func() {
		f.pub.beforeWrite = nil
		f.edit(t, f.cfg.PublicDir, `sku="N"`, `sku="N-edit-concurrent"`)
	}
	retry, err := f.pub.Ingest(ctx, false)
	if err != nil || !retry {
		t.Fatalf("retry=%v err=%v", retry, err)
	}
	if !strings.Contains(string(f.read(t, f.cfg.PublicDir)), "N-edit-concurrent") {
		t.Fatal("écrasé")
	}
	if p := f.ingest(t, f.pub); p.Status != StatusPending {
		t.Fatalf("%+v", p)
	}
	if !strings.Contains(string(f.read(t, f.cfg.PublicDir)), "N-edit-concurrent") {
		t.Fatal("écrasé au second passage")
	}
}

func TestSecureCommitOnlySecureNodes(t *testing.T) {
	f := newFixture(t)
	f.edit(t, f.cfg.SecureDir, ">x<", ">piraté<")
	f.edit(t, f.cfg.SecureDir, "</catalog>", `<note>confidentiel</note></catalog>`)
	ci := f.commit(t, f.sec, "Ma note")
	got := string(f.tip(t, "secure"))
	if strings.Contains(got, "piraté") || !strings.Contains(got, "confidentiel") || !strings.Contains(got, `vault:origin="secure"`) {
		t.Fatalf("contenu committé:\n%s", got)
	}
	if ci.Author != carol {
		t.Fatalf("%+v", ci)
	}
	if !bytes.Equal(f.tip(t, "public"), f.seed) || strings.Contains(string(f.read(t, f.cfg.PublicDir)), "confidentiel") {
		t.Fatal("fuite vers public")
	}
}

func TestRestorePublic(t *testing.T) {
	f := newFixture(t)
	v0 := f.tip(t, "public")
	f.edit(t, f.cfg.PublicDir, ">x<", ">v1<")
	c1 := f.commit(t, f.pub, "v1")
	f.edit(t, f.cfg.PublicDir, ">v1<", ">v2<")
	c2 := f.commit(t, f.pub, "v2")

	res, err := f.pub.Restore(ctx, RestoreRequest{Version: c1.Hash, Label: "v1", Author: carol})
	if err != nil {
		t.Fatal(err)
	}
	if res.Commit.Message != "Restauration de la version v1" || res.Commit.Parents[0] != c2.Hash {
		t.Fatalf("%+v", res.Commit)
	}
	if !strings.Contains(string(f.tip(t, "public")), ">v1<") || !bytes.Equal(f.read(t, f.cfg.PublicDir), f.tip(t, "public")) {
		t.Fatal("contenu non restauré")
	}
	// l'historique n'est jamais réécrit : v2 est toujours là
	log, _ := f.git.Log(ctx, "public", 0, 10)
	if len(log) != 4 || log[1].Hash != c2.Hash {
		t.Fatalf("%+v", log)
	}
	// restaurer l'état courant : rien à faire
	if _, err := f.pub.Restore(ctx, RestoreRequest{Version: res.Commit.Hash, Author: carol}); !errors.Is(err, ErrNothingToCommit) {
		t.Fatalf("%v", err)
	}
	// version initiale
	if _, err := f.pub.Restore(ctx, RestoreRequest{Version: log[3].Hash, Author: carol}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.tip(t, "public"), v0) {
		t.Fatal("retour à la version initiale incorrect")
	}
	// version inconnue ou invalide
	for _, v := range []string{strings.Repeat("a", 40), "HEAD", "", "secure"} {
		if _, err := f.pub.Restore(ctx, RestoreRequest{Version: v, Author: carol}); !errors.Is(err, gitbackend.ErrNotFound) {
			t.Fatalf("%q: %v", v, err)
		}
	}
}

func TestRestoreRefusesPendingUnlessDiscarded(t *testing.T) {
	f := newFixture(t)
	f.edit(t, f.cfg.PublicDir, ">x<", ">v1<")
	c1 := f.commit(t, f.pub, "v1")
	f.edit(t, f.cfg.PublicDir, ">v1<", ">v2<")
	c2 := f.commit(t, f.pub, "v2")
	f.edit(t, f.cfg.PublicDir, ">v2<", ">brouillon<")

	if _, err := f.pub.Restore(ctx, RestoreRequest{Version: c1.Hash, Author: carol}); !errors.Is(err, ErrPendingChanges) {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(string(f.read(t, f.cfg.PublicDir)), "brouillon") || f.git == nil {
		t.Fatal("le brouillon doit rester intact")
	}
	res, err := f.pub.Restore(ctx, RestoreRequest{Version: c1.Hash, Author: carol, DiscardPending: true})
	if err != nil || res.Commit.Parents[0] != c2.Hash {
		t.Fatalf("%v", err)
	}
	if strings.Contains(string(f.read(t, f.cfg.PublicDir)), "brouillon") || !strings.Contains(string(f.read(t, f.cfg.PublicDir)), ">v1<") {
		t.Fatal("fichier non remplacé")
	}
	if p := f.ingest(t, f.pub); p.Status != StatusClean {
		t.Fatalf("%+v", p)
	}
}

func TestRestoreSecureOnlySecureNodes(t *testing.T) {
	f := newFixture(t)
	f.edit(t, f.cfg.SecureDir, "</catalog>", `<note>v1</note></catalog>`)
	c1 := f.commit(t, f.sec, "note v1")
	f.edit(t, f.cfg.SecureDir, ">v1<", ">v2<")
	f.commit(t, f.sec, "note v2")

	// un commit public est fusionné dans secure (simulé)
	head := parse(t, f.tip(t, "secure"))
	head.Root.Children[0].Children[0].Text = "x-public" // nœud public
	f.commitTo(t, "secure", head)

	res, err := f.sec.Restore(ctx, RestoreRequest{Version: c1.Hash, Label: "note v1", Author: carol})
	if err != nil {
		t.Fatal(err)
	}
	got := string(f.tip(t, "secure"))
	if !strings.Contains(got, ">v1<") || strings.Contains(got, ">v2<") {
		t.Fatalf("nœud secure non restauré:\n%s", got)
	}
	if !strings.Contains(got, "x-public") {
		t.Fatalf("le contenu public de head a été perdu:\n%s", got)
	}
	if len(res.Skipped) != 0 {
		t.Fatalf("%+v", res.Skipped)
	}
	if !bytes.Equal(f.read(t, f.cfg.SecureDir), f.tip(t, "secure")) {
		t.Fatal("le fichier local n'a pas suivi")
	}
	if p := f.ingest(t, f.sec); p.Status != StatusClean {
		t.Fatalf("%+v", p)
	}
}

func TestAutoCommit(t *testing.T) {
	f := newFixture(t)
	bot := gitbackend.Identity{Name: "xmlvault-auto", Email: "auto@xmlvault.invalid"}
	var errs []error
	ac, err := NewAutoCommitter(f.pub, 200*time.Millisecond, bot, func(err error) { errs = append(errs, err) })
	if err != nil {
		t.Fatal(err)
	}
	defer ac.Close()
	ing := func() {
		if _, err := ac.Ingest(ctx, true); err != nil {
			t.Fatal(err)
		}
	}
	commits := func() int {
		l, _ := f.git.Log(ctx, "public", 0, 50)
		return len(l)
	}

	f.edit(t, f.cfg.PublicDir, ">x<", ">secret-contenu<")
	ing()
	time.Sleep(120 * time.Millisecond)
	// nouvelle édition avant la fin du délai : le minuteur repart
	f.edit(t, f.cfg.PublicDir, ">secret-contenu<", ">secret-contenu-2<")
	ing()
	time.Sleep(120 * time.Millisecond)
	if commits() != 1 {
		t.Fatalf("commit prématuré (%d)", commits())
	}
	ing() // rescan : hash inchangé, ne repousse pas le minuteur
	deadline := time.Now().Add(3 * time.Second)
	for commits() != 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	l, _ := f.git.Log(ctx, "public", 0, 5)
	if len(l) != 2 {
		t.Fatalf("auto-commit absent (%d)", len(l))
	}
	if l[0].Author != bot || !strings.HasPrefix(l[0].Message, "Mise à jour automatique : 1 modification(s)") {
		t.Fatalf("%+v", l[0])
	}
	if strings.Contains(l[0].Message, "secret") {
		t.Fatal("le message ne doit contenir aucun contenu")
	}
	time.Sleep(300 * time.Millisecond)
	if commits() != 2 || len(errs) != 0 {
		t.Fatalf("commits=%d errs=%v", commits(), errs)
	}
	if p := f.pub.Pending(); p.Status != StatusClean {
		t.Fatalf("%+v", p)
	}
	if !bytes.Equal(f.read(t, f.cfg.PublicDir), f.tip(t, "public")) {
		t.Fatal("fichier non canonique après auto-commit")
	}
	_ = filepath.Join
	_ = os.Remove
}

func TestAutoCommitValidates(t *testing.T) {
	if _, err := NewAutoCommitter(nil, time.Second, carol, nil); err == nil {
		t.Fatal("service nil accepté")
	}
	f := newFixture(t)
	if _, err := NewAutoCommitter(f.pub, 0, carol, nil); err == nil {
		t.Fatal("délai nul accepté")
	}
}
