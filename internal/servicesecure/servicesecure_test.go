package servicesecure_test

import (
	"strings"
	"testing"

	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
	"github.com/xmlvault/xmlvault/internal/rbac"
	"github.com/xmlvault/xmlvault/internal/servicesecure"
	"github.com/xmlvault/xmlvault/internal/testenv"
	"github.com/xmlvault/xmlvault/internal/versions"
)

func TestSecureUserCommitsOnlySecureNodes(t *testing.T) {
	e := testenv.New(t)
	s := e.Accounts[rbac.RoleSecureUser]
	// une note secure + une tentative de modifier un nœud public
	e.Edit(domain.OriginSecure, func(d *domain.Document) {
		testenv.AddNote(0, "confidentiel")(d)
		d.Root.Children[1].Children[0].Text = "falsifié"
	})
	p, err := e.Secure.Pending(s)
	if err != nil || p.Reverted == 0 || len(p.Changes) != 1 || p.Changes[0].New.Origin != domain.OriginSecure {
		t.Fatalf("%v %+v", err, p)
	}
	ci, err := e.Secure.Commit(e.Ctx, s, p.FileHash, "note")
	if err != nil || ci.Author != (gitbackend.Identity{Name: "Sam", Email: "sam@example.org"}) {
		t.Fatalf("%v %+v", err, ci)
	}
	data, _, _ := e.Git.ReadFile(e.Ctx, gitbackend.BranchSecure)
	if !strings.Contains(string(data), "confidentiel") || strings.Contains(string(data), "falsifié") {
		t.Fatalf("%s", data)
	}
	pub, _, _ := e.Git.ReadFile(e.Ctx, gitbackend.BranchPublic)
	if strings.Contains(string(pub), "confidentiel") {
		t.Fatal("fuite vers public")
	}
}

func TestUserCannotReachSecure(t *testing.T) {
	e := testenv.New(t)
	log, _ := e.Secure.Log(e.Ctx, e.Accounts[rbac.RoleAdmin], 0, 1)
	head := log[0].Hash
	u := e.Accounts[rbac.RoleUser]
	calls := map[string]error{}
	_, calls["Pending"] = e.Secure.Pending(u)
	_, calls["Rescan"] = e.Secure.Rescan(e.Ctx, u)
	_, calls["Commit"] = e.Secure.Commit(e.Ctx, u, "h", "m")
	_, calls["Log"] = e.Secure.Log(e.Ctx, u, 0, 1)
	_, calls["Diff"] = e.Secure.Diff(e.Ctx, u, head, head)
	_, calls["Tags"] = e.Secure.Tags(e.Ctx, u)
	_, calls["CreateTag"] = e.Secure.CreateTag(e.Ctx, u, "v", head, "m")
	_, calls["Restore"] = e.Secure.Restore(e.Ctx, u, head, "", false)
	_, calls["SyncStatus"] = e.Secure.SyncStatus(u)
	for op, err := range calls {
		if err != rbac.ErrNotFound {
			t.Errorf("%s : %v", op, err)
		}
	}
	// le secure_user, lui, n'a pas accès à public
	if _, err := e.Public.Log(e.Ctx, e.Accounts[rbac.RoleSecureUser], 0, 1); err != rbac.ErrNotFound {
		t.Fatal(err)
	}
}

func TestSyncStatusHidesConflictDetails(t *testing.T) {
	e := testenv.New(t)
	s, u := e.Accounts[rbac.RoleSecureUser], e.Accounts[rbac.RoleUser]
	e.Edit(domain.OriginSecure, testenv.AddNote(0, "sous A"))
	p, _ := e.Secure.Pending(s)
	if _, err := e.Secure.Commit(e.Ctx, s, p.FileHash, "note"); err != nil {
		t.Fatal(err)
	}
	e.Edit(domain.OriginPublic, func(d *domain.Document) { d.Root.Children = d.Root.Children[1:] })
	pp, _ := e.Public.Pending(u)
	if _, err := e.Public.Commit(e.Ctx, u, pp.FileHash, "supprime A"); err != nil {
		t.Fatalf("la suppression est acceptée côté public : %v", err)
	}
	if _, err := e.Orch.SyncOnce(e.Ctx); err != nil {
		t.Fatal(err)
	}
	v, err := e.Secure.SyncStatus(s)
	if err != nil || v.State != "conflict" || !v.ConflictOpen || v.ConflictPoints != 1 || v.ConflictID == "" {
		t.Fatalf("%v %+v", err, v)
	}
}

func TestRefusesPublicHandles(t *testing.T) {
	e := testenv.New(t)
	secVer, _ := versions.New(e.Git, gitbackend.BranchSecure)
	pubVer, _ := versions.New(e.Git, gitbackend.BranchPublic)
	if _, err := servicesecure.New(e.PubIng, secVer, e.Orch, nil); err == nil {
		t.Fatal("dossier public accepté")
	}
	if _, err := servicesecure.New(e.SecIng, pubVer, e.Orch, nil); err == nil {
		t.Fatal("branche public acceptée")
	}
	if _, err := servicesecure.New(e.SecIng, secVer, nil, nil); err == nil {
		t.Fatal("source d'état manquante acceptée")
	}
}
