package servicepublic_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
	"github.com/xmlvault/xmlvault/internal/ingest"
	"github.com/xmlvault/xmlvault/internal/rbac"
	"github.com/xmlvault/xmlvault/internal/servicepublic"
	"github.com/xmlvault/xmlvault/internal/testenv"
	"github.com/xmlvault/xmlvault/internal/versions"
)

func TestUserCommitsAsSessionIdentity(t *testing.T) {
	e := testenv.New(t)
	u := e.Accounts[rbac.RoleUser]
	e.Edit(domain.OriginPublic, func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "x2" })
	p, err := e.Public.Pending(u)
	if err != nil || p.Status != ingest.StatusPending {
		t.Fatalf("%v %+v", err, p)
	}
	ci, err := e.Public.Commit(e.Ctx, u, p.FileHash, "x2")
	if err != nil {
		t.Fatal(err)
	}
	if ci.Author != (gitbackend.Identity{Name: "Ursula", Email: "ursula@example.org"}) {
		t.Fatalf("l'auteur doit être la session web : %+v", ci.Author)
	}
	log, err := e.Public.Log(e.Ctx, u, 0, 10)
	if err != nil || len(log) != 2 || log[0].Hash != ci.Hash {
		t.Fatalf("%v %+v", err, log)
	}
	if _, err := e.Public.CreateTag(e.Ctx, u, "v1", ci.Hash, "première"); err != nil {
		t.Fatal(err)
	}
	cs, err := e.Public.Diff(e.Ctx, u, log[1].Hash, "v1")
	if err != nil || len(cs) != 1 || cs[0].Kind != domain.Modified {
		t.Fatalf("%v %+v", err, cs)
	}
	r, err := e.Public.Restore(e.Ctx, u, log[1].Hash, "", false)
	if err != nil || r.Commit.Author.Name != "Ursula" {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestOutOfScopeIsNotFound(t *testing.T) {
	e := testenv.New(t)
	log, _ := e.Public.Log(e.Ctx, e.Accounts[rbac.RoleUser], 0, 1)
	head := log[0].Hash
	for name, p := range map[string]rbac.Principal{
		"secure_user": e.Accounts[rbac.RoleSecureUser],
		"anonyme":     {},
	} {
		t.Run(name, func(t *testing.T) {
			calls := map[string]error{}
			_, calls["Pending"] = e.Public.Pending(p)
			_, calls["Rescan"] = e.Public.Rescan(e.Ctx, p)
			_, calls["Commit"] = e.Public.Commit(e.Ctx, p, "h", "m")
			_, calls["Log"] = e.Public.Log(e.Ctx, p, 0, 1)
			_, calls["Diff"] = e.Public.Diff(e.Ctx, p, head, head)
			_, calls["Tags"] = e.Public.Tags(e.Ctx, p)
			_, calls["CreateTag"] = e.Public.CreateTag(e.Ctx, p, "v", head, "m")
			_, calls["Restore"] = e.Public.Restore(e.Ctx, p, head, "", false)
			for op, err := range calls {
				if err != rbac.ErrNotFound {
					t.Errorf("%s : %v", op, err)
				}
			}
		})
	}
	// une version inconnue donne exactement la même erreur qu'un refus
	_, err := e.Public.Diff(e.Ctx, e.Accounts[rbac.RoleUser], head, strings.Repeat("0", 40))
	if err != rbac.ErrNotFound {
		t.Fatalf("%v", err)
	}
	if _, err := e.Public.Restore(e.Ctx, e.Accounts[rbac.RoleUser], "etiquette-inconnue", "", false); err != rbac.ErrNotFound {
		t.Fatalf("%v", err)
	}
}

func TestAdminHasPublicAccess(t *testing.T) {
	e := testenv.New(t)
	if _, err := e.Public.Log(e.Ctx, e.Accounts[rbac.RoleAdmin], 0, 1); err != nil {
		t.Fatal(err)
	}
}

func TestRefusesSecureHandles(t *testing.T) {
	e := testenv.New(t)
	pubVer, _ := versions.New(e.Git, gitbackend.BranchPublic)
	secVer, _ := versions.New(e.Git, gitbackend.BranchSecure)
	if _, err := servicepublic.New(e.SecIng, pubVer, nil); err == nil {
		t.Fatal("dossier secure accepté")
	}
	if _, err := servicepublic.New(e.PubIng, secVer, nil); err == nil {
		t.Fatal("branche secure acceptée")
	}
	if _, err := servicepublic.New(nil, nil, nil); err == nil || errors.Is(err, rbac.ErrNotFound) {
		t.Fatal(err)
	}
}
