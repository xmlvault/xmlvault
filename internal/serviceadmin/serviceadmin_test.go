package serviceadmin_test

import (
	"strings"
	"testing"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/auth"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
	"github.com/xmlvault/xmlvault/internal/orchestrator"
	"github.com/xmlvault/xmlvault/internal/rbac"
	"github.com/xmlvault/xmlvault/internal/serviceadmin"
	"github.com/xmlvault/xmlvault/internal/testenv"
)

// conflict : sam ajoute une note secure sous A, ursula supprime A.
func conflict(t *testing.T) (*testenv.Env, *orchestrator.Conflict) {
	t.Helper()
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
		t.Fatal(err)
	}
	res, err := e.Orch.SyncOnce(e.Ctx)
	if err != nil || res.Outcome != orchestrator.OutcomeConflict {
		t.Fatalf("%v %+v", err, res)
	}
	return e, res.Conflict
}

func TestOnlyAdminReachesAdminOperations(t *testing.T) {
	e, c := conflict(t)
	for _, role := range []rbac.Role{rbac.RoleUser, rbac.RoleSecureUser} {
		p := e.Accounts[role]
		calls := map[string]error{}
		_, calls["SyncStatus"] = e.Admin.SyncStatus(p)
		calls["TriggerSync"] = e.Admin.TriggerSync(p)
		_, calls["Conflicts"] = e.Admin.Conflicts(p, 0, 10)
		_, calls["Conflict"] = e.Admin.Conflict(p, c.ID)
		_, calls["Preview"] = e.Admin.Preview(e.Ctx, p, serviceadmin.Arbitration{ConflictID: c.ID})
		_, calls["Resolve"] = e.Admin.Resolve(e.Ctx, p, serviceadmin.Arbitration{ConflictID: c.ID, Decisions: domainKeep(c)}, "x")
		_, calls["Users"] = e.Admin.Users(e.Ctx, p)
		_, calls["CreateUser"] = e.Admin.CreateUser(e.Ctx, p, auth.NewUser{Username: "evil", Role: rbac.RoleAdmin, Password: testenv.Password}, "x")
		_, calls["UpdateUser"] = e.Admin.UpdateUser(e.Ctx, p, p.UserID, auth.UserUpdate{Role: ptr(rbac.RoleAdmin)}, "x")
		_, calls["Audit"] = e.Admin.Audit(e.Ctx, p, audit.Query{})
		for op, err := range calls {
			if err != rbac.ErrNotFound {
				t.Errorf("%s / %s : %v", role, op, err)
			}
		}
	}
	// rien n'a bougé : le conflit est toujours ouvert, aucun compte créé
	if a, _ := e.DB.Conflicts().Active(); a == nil || a.ID != c.ID {
		t.Fatal("un non-admin a fermé le conflit")
	}
	if _, err := e.DB.Accounts().UserByName(e.Ctx, "evil"); err == nil {
		t.Fatal("un non-admin a créé un compte")
	}
}

func domainKeep(c *orchestrator.Conflict) []domain.Decision {
	return []domain.Decision{{OrphanID: c.Items[0].NodeID, Kind: domain.DecideKeep}}
}

func ptr[T any](v T) *T { return &v }

func TestAdminResolvesConflict(t *testing.T) {
	e, c := conflict(t)
	a := e.Accounts[rbac.RoleAdmin]
	list, err := e.Admin.Conflicts(a, 0, 10)
	if err != nil || len(list) != 1 || list[0].ID != c.ID {
		t.Fatalf("%v %+v", err, list)
	}
	if _, err := e.Admin.Conflict(a, "conflict-9999"); err != rbac.ErrNotFound {
		t.Fatal(err)
	}
	pv, err := e.Admin.Preview(e.Ctx, a, serviceadmin.Arbitration{ConflictID: c.ID})
	if err != nil || !strings.Contains(string(pv.After), `vault:retained="true"`) {
		t.Fatalf("%v %s", err, pv.After)
	}
	res, err := e.Admin.Resolve(e.Ctx, a, serviceadmin.Arbitration{ConflictID: c.ID, Decisions: domainKeep(c)}, "192.0.2.50")
	if err != nil || res.Outcome != orchestrator.OutcomeMerged {
		t.Fatalf("%v %+v", err, res)
	}
	log, _ := e.Secure.Log(e.Ctx, a, 0, 1)
	if log[0].Hash != res.MergeCommit || log[0].Author.Name != "admin" {
		t.Fatalf("%+v", log[0])
	}
	got, _ := e.Admin.Conflict(a, c.ID)
	if got.Status != orchestrator.ConflictResolved || got.ResolvedBy != "admin" {
		t.Fatalf("%+v", got)
	}
	evs, err := e.Admin.Audit(e.Ctx, a, audit.Query{Action: audit.ActionConflictArbitrated})
	if err != nil || len(evs) != 1 || evs[0].Actor != "admin" || evs[0].IP != "192.0.2.50" {
		t.Fatalf("%v %+v", err, evs)
	}
	pub, _, _ := e.Git.ReadFile(e.Ctx, gitbackend.BranchPublic)
	if strings.Contains(string(pub), "sous A") || strings.Contains(string(pub), "retained") {
		t.Fatal("public ne doit rien recevoir de secure")
	}
}

func TestAdminManagesAccounts(t *testing.T) {
	e := testenv.New(t)
	a := e.Accounts[rbac.RoleAdmin]
	u, err := e.Admin.CreateUser(e.Ctx, a, auth.NewUser{Username: "nina", Role: rbac.RoleUser, Password: testenv.Password}, "192.0.2.1")
	if err != nil || u.PasswordHash != "" {
		t.Fatalf("%v %+v", err, u)
	}
	nina := e.Login("nina")
	if _, err := e.Public.Log(e.Ctx, nina, 0, 1); err != nil {
		t.Fatal(err)
	}
	// promotion en secure_user : la session en cours est invalidée
	if _, err := e.Admin.UpdateUser(e.Ctx, a, u.ID, auth.UserUpdate{Role: ptr(rbac.RoleSecureUser)}, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	nina = e.Login("nina")
	if _, err := e.Public.Log(e.Ctx, nina, 0, 1); err != rbac.ErrNotFound {
		t.Fatal("le nouveau rôle doit s'appliquer")
	}
	if _, err := e.Secure.Log(e.Ctx, nina, 0, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Admin.UpdateUser(e.Ctx, a, 9999, auth.UserUpdate{Unlock: true}, "x"); err != rbac.ErrNotFound {
		t.Fatal(err)
	}
	us, err := e.Admin.Users(e.Ctx, a)
	if err != nil || len(us) != 4 {
		t.Fatalf("%v %d", err, len(us))
	}
	for _, x := range us {
		if x.PasswordHash != "" {
			t.Fatal("empreinte exposée")
		}
	}
	evs, _ := e.Admin.Audit(e.Ctx, a, audit.Query{Action: auth.ActionUserUpdated})
	if len(evs) != 1 || !strings.Contains(evs[0].Detail, "secure_user") || evs[0].Actor != "admin" {
		t.Fatalf("%+v", evs)
	}
}
