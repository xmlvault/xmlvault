package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/auth"
	"github.com/xmlvault/xmlvault/internal/rbac"
)

func TestAuditAppendOnlyAndQuery(t *testing.T) {
	d, _ := openTemp(t)
	a := d.Audit()
	a.Record(audit.Event{Time: t0, Actor: "alice", Action: "login", Level: "auth", IP: "192.0.2.1", Detail: "ok"})
	a.Record(audit.Event{Time: t0.Add(time.Minute), Actor: "bob\n[faux] admin", Action: "login_failed", Level: "auth", Detail: strings.Repeat("é", 2000)})
	a.Record(audit.Event{Time: t0.Add(2 * time.Minute), Actor: "system", Action: "sync_merged", Level: "secure"})

	all, err := a.List(context.Background(), audit.Query{})
	if err != nil || len(all) != 3 || all[0].Action != "sync_merged" || !all[2].Time.Equal(t0) {
		t.Fatalf("%v %+v", err, all)
	}
	if strings.ContainsAny(all[1].Actor, "\n\r") || len(all[1].Detail) > 1000 || !strings.HasPrefix(all[1].Detail, "é") {
		t.Fatalf("champ non assaini : %q", all[1].Actor)
	}
	got, _ := a.List(context.Background(), audit.Query{Level: "auth", Since: t0.Add(30 * time.Second)})
	if len(got) != 1 || got[0].Action != "login_failed" {
		t.Fatalf("%+v", got)
	}
	got, _ = a.List(context.Background(), audit.Query{Actor: "alice", Limit: 5})
	if len(got) != 1 || got[0].IP != "192.0.2.1" {
		t.Fatalf("%+v", got)
	}
	if _, err := d.Accounts().CreateUser(context.Background(), auth.User{Username: "bob", DisplayName: "Bob", Role: rbac.RoleUser, PasswordHash: "h", CreatedAt: t0, UpdatedAt: t0}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`UPDATE audit SET detail = 'x'`, `DELETE FROM audit`, `DELETE FROM users`} {
		if _, err := d.db.Exec(q); err == nil {
			t.Fatalf("%s accepté", q)
		}
	}
}
