package rbac

import (
	"errors"
	"testing"
)

func pr(r Role) Principal {
	return Principal{UserID: 1, Username: "bob", Role: r, SessionID: "s"}
}

var all = []Permission{PublicRead, PublicWrite, SecureRead, SecureWrite, SyncRead, SyncAdmin, UsersManage, AuditRead, SystemRead, AccountSelf}

func TestPolicyMatrix(t *testing.T) {
	want := map[Role][]Permission{
		RoleUser:       {PublicRead, PublicWrite, AccountSelf},
		RoleSecureUser: {SecureRead, SecureWrite, SyncRead, AccountSelf},
		RoleAdmin:      all,
	}
	for role, perms := range want {
		allowed := map[Permission]bool{}
		for _, p := range perms {
			allowed[p] = true
		}
		for _, p := range all {
			if Allowed(pr(role), p) != allowed[p] {
				t.Errorf("%s / %s : attendu %v", role, p, allowed[p])
			}
		}
	}
}

func TestUserAndSecureUserAreDisjoint(t *testing.T) {
	for _, p := range []Permission{SecureRead, SecureWrite, SyncRead, SyncAdmin, UsersManage, AuditRead, SystemRead} {
		if Allowed(pr(RoleUser), p) {
			t.Errorf("user ne doit pas avoir %s", p)
		}
	}
	for _, p := range []Permission{PublicRead, PublicWrite, SyncAdmin, UsersManage, AuditRead, SystemRead} {
		if Allowed(pr(RoleSecureUser), p) {
			t.Errorf("secure_user ne doit pas avoir %s", p)
		}
	}
}

func TestDenyByDefault(t *testing.T) {
	cases := []Principal{
		{},
		{UserID: 1, Username: "x", SessionID: "s", Role: "root"},
		{UserID: 1, Username: "x", Role: RoleAdmin},                 // sans session
		{UserID: 0, Username: "x", SessionID: "s", Role: RoleAdmin}, // sans id
		{UserID: 1, SessionID: "s", Role: RoleAdmin},                // sans nom
	}
	for _, p := range cases {
		for _, perm := range append(all, "inconnue") {
			if Allowed(p, perm) {
				t.Fatalf("%+v / %s autorisé", p, perm)
			}
		}
	}
	if Allowed(pr(RoleAdmin), "inconnue") {
		t.Fatal("permission inconnue autorisée")
	}
	if err := Require(pr(RoleUser), SecureRead); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := Require(pr(RoleUser), PublicRead); err != nil {
		t.Fatal(err)
	}
}

func TestIdentity(t *testing.T) {
	p := Principal{Username: "bob", DisplayName: " Bob B. ", Email: "bob@example.org"}
	if id := p.Identity(); id.Name != "Bob B." || id.Email != "bob@example.org" {
		t.Fatalf("%+v", id)
	}
	p = Principal{Username: "bob", Email: "pas un email"}
	if id := p.Identity(); id.Name != "bob" || id.Email != "bob@users.xmlvault.invalid" {
		t.Fatalf("%+v", id)
	}
}
