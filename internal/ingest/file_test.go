package ingest

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteWorkingFromEditor(t *testing.T) {
	f := newFixture(t)
	w, err := f.pub.ReadWorking(ctx)
	if err != nil || w.Name != "data.xml" || w.Hash != sum(f.read(t, f.cfg.PublicDir)) {
		t.Fatalf("%+v %v", w, err)
	}
	edited := strings.Replace(string(w.Content), ">x<", ">nouveau<", 1)
	got, p, err := f.pub.WriteWorking(ctx, w.Hash, []byte(edited))
	if err != nil {
		t.Fatal(err)
	}
	if p.Status != StatusPending || len(p.Changes) != 1 || p.FileHash != got.Hash {
		t.Fatalf("%+v", p)
	}
	if string(f.read(t, f.cfg.PublicDir)) != string(got.Content) || !strings.Contains(string(got.Content), "nouveau") {
		t.Fatalf("fichier sur le disque :\n%s", f.read(t, f.cfg.PublicDir))
	}
	// le hash ouvert est périmé : rien n'est écrit
	if _, _, err := f.pub.WriteWorking(ctx, w.Hash, []byte(w.Content)); !errors.Is(err, ErrStale) {
		t.Fatalf("attendu ErrStale : %v", err)
	}
	if !strings.Contains(string(f.read(t, f.cfg.PublicDir)), "nouveau") {
		t.Fatal("le fichier a été écrasé")
	}
}

func TestWriteWorkingRejectsInvalidContent(t *testing.T) {
	f := newFixture(t)
	w, err := f.pub.ReadWorking(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"<catalog>", `<!DOCTYPE x [<!ENTITY a "b">]><catalog/>`, ""} {
		if _, _, err := f.pub.WriteWorking(ctx, w.Hash, []byte(bad)); !errors.Is(err, ErrInvalidContent) {
			t.Fatalf("%q : %v", bad, err)
		}
	}
	if sum(f.read(t, f.cfg.PublicDir)) != w.Hash {
		t.Fatal("un contenu invalide a été écrit")
	}
}

// Dans le dossier secure, l'écriture passe par les mêmes droits que le dossier :
// le fichier retourné est celui du disque, modification publique annulée.
func TestWriteWorkingSecureAppliesRights(t *testing.T) {
	f := newFixture(t)
	w, err := f.sec.ReadWorking(ctx)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(w.Content), ">x<", ">piraté<", 1)
	edited = strings.Replace(edited, "</catalog>", `<item sku="S"><name>mien</name></item></catalog>`, 1)
	got, p, err := f.sec.WriteWorking(ctx, w.Hash, []byte(edited))
	if err != nil {
		t.Fatal(err)
	}
	if p.Reverted != 1 || strings.Contains(string(got.Content), "piraté") || !strings.Contains(string(got.Content), "mien") {
		t.Fatalf("%+v\n%s", p, got.Content)
	}
}

func TestReadWorkingRestoresMissingFile(t *testing.T) {
	f := newFixture(t)
	if err := os.Remove(filepath.Join(f.cfg.PublicDir, "data.xml")); err != nil {
		t.Fatal(err)
	}
	w, err := f.pub.ReadWorking(ctx)
	if err != nil || len(w.Content) == 0 {
		t.Fatalf("%+v %v", w, err)
	}
}
