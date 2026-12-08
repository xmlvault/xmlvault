package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xmlvault/xmlvault/internal/orchestrator"
)

func openTemp(t *testing.T) (*DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "xmlvault.db")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, path
}

var t0 = time.Date(2026, 11, 17, 10, 0, 0, 123, time.UTC)

func sample() orchestrator.Conflict {
	return orchestrator.Conflict{
		SecureTip: "1111111111111111111111111111111111111111",
		PublicTip: "2222222222222222222222222222222222222222",
		OpenedAt:  t0,
		Items: []orchestrator.ConflictItem{
			{Kind: orchestrator.KindSecureNodeOrphaned, NodeID: "n1", Path: "/catalog/item[1]/note[1]", AncestorID: "a1", Detail: "d1"},
			{Kind: orchestrator.KindBecameText, NodeID: "n2", Path: "/catalog/item[2]/note[1]", AncestorID: "a2", Detail: "d2"},
		},
	}
}

func TestConflictLifecycle(t *testing.T) {
	d, _ := openTemp(t)
	s := d.Conflicts()
	if a, err := s.Active(); err != nil || a != nil {
		t.Fatalf("%v %+v", err, a)
	}
	c, err := s.Open(sample())
	if err != nil || c.ID != "conflict-0001" || c.Status != orchestrator.ConflictOpen {
		t.Fatalf("%v %+v", err, c)
	}
	if _, err := s.Open(sample()); !errors.Is(err, ErrConflictAlreadyOpen) {
		t.Fatalf("un seul conflit ouvert à la fois: %v", err)
	}
	a, err := s.Active()
	if err != nil || a == nil || a.ID != c.ID || len(a.Items) != 2 || a.Items[1] != sample().Items[1] || !a.OpenedAt.Equal(t0) {
		t.Fatalf("%v %+v", err, a)
	}
	cl := orchestrator.Closure{Status: orchestrator.ConflictResolved, Resolution: "1 conservé(s)", At: t0.Add(time.Hour), By: "Alice", Commit: "3333333333333333333333333333333333333333"}
	if err := s.Close(c.ID, cl); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(c.ID, cl); !errors.Is(err, orchestrator.ErrConflictClosed) {
		t.Fatal(err)
	}
	got, err := s.Get(c.ID)
	if err != nil || got.Status != orchestrator.ConflictResolved || got.ResolvedBy != "Alice" || got.Commit != cl.Commit || !got.ClosedAt.Equal(cl.At) || got.Resolution != cl.Resolution {
		t.Fatalf("%v %+v", err, got)
	}
	if a, _ := s.Active(); a != nil {
		t.Fatal("aucun conflit ouvert attendu")
	}
	c2, err := s.Open(sample())
	if err != nil || c2.ID != "conflict-0002" {
		t.Fatalf("%v %+v", err, c2)
	}
	list, err := s.List(0, 10)
	if err != nil || len(list) != 2 || list[0].ID != c2.ID || list[1].ID != c.ID {
		t.Fatalf("%v %+v", err, list)
	}
	if list, _ := s.List(1, 10); len(list) != 1 || list[0].ID != c.ID {
		t.Fatalf("%+v", list)
	}
}

func TestConflictErrors(t *testing.T) {
	d, _ := openTemp(t)
	s := d.Conflicts()
	for _, id := range []string{"", "conflict-1", "conflict-0001", "conflict-00a1", "x-0001", "conflict-0000", "conflict-00001"} {
		if _, err := s.Get(id); !errors.Is(err, orchestrator.ErrConflictNotFound) {
			t.Fatalf("%q: %v", id, err)
		}
		if err := s.Close(id, orchestrator.Closure{Status: orchestrator.ConflictResolved}); !errors.Is(err, orchestrator.ErrConflictNotFound) {
			t.Fatalf("%q: %v", id, err)
		}
	}
	c, _ := s.Open(sample())
	if err := s.Close(c.ID, orchestrator.Closure{Status: orchestrator.ConflictOpen}); err == nil {
		t.Fatal("fermeture avec le statut open acceptée")
	}
}

func TestHistoryIsAppendOnly(t *testing.T) {
	d, _ := openTemp(t)
	s := d.Conflicts()
	c, _ := s.Open(sample())
	if err := s.Close(c.ID, orchestrator.Closure{Status: orchestrator.ConflictSuperseded, At: t0}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE conflicts SET resolution = 'falsifié'`,
		`DELETE FROM conflicts`,
		`UPDATE conflict_items SET detail = 'falsifié'`,
		`DELETE FROM conflict_items`,
	} {
		if _, err := d.db.Exec(q); err == nil {
			t.Fatalf("%s accepté", q)
		}
	}
	got, _ := s.Get(c.ID)
	if got.Resolution != "" || len(got.Items) != 2 {
		t.Fatalf("%+v", got)
	}
}

func TestPersistsAcrossReopen(t *testing.T) {
	d, path := openTemp(t)
	c, _ := d.Conflicts().Open(sample())
	d.Close()
	d2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	a, err := d2.Conflicts().Active()
	if err != nil || a == nil || a.ID != c.ID || len(a.Items) != 2 {
		t.Fatalf("%v %+v", err, a)
	}
}

func TestFilePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xmlvault.db")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("%v", st.Mode().Perm())
	}
	for _, bad := range []string{"", "x.db?mode=memory", "x#y"} {
		if _, err := Open(bad); err == nil {
			t.Fatalf("%q accepté", bad)
		}
	}
	if _, err := Open(t.TempDir()); err == nil {
		t.Fatal("répertoire accepté")
	}
}

func TestRefusesNewerSchema(t *testing.T) {
	d, path := openTemp(t)
	if _, err := d.db.Exec(`PRAGMA user_version = 99`); err != nil {
		t.Fatal(err)
	}
	d.Close()
	if _, err := Open(path); err == nil {
		t.Fatal("schéma plus récent accepté")
	}
}
