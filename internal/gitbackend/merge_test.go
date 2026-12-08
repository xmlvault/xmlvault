package gitbackend

import (
	"context"
	"errors"
	"strings"
	"testing"
)

var sync1 = Identity{Name: "xmlvault-sync", Email: "sync@xmlvault.invalid"}

func TestMergePublicIntoSecure(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	ctx := context.Background()
	initial := tipOf(t, e, "public")

	// au départ, public est déjà intégré
	if ok, err := b.IsMerged(ctx, initial); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if base, err := b.MergeBase(ctx); err != nil || base != initial {
		t.Fatalf("%s %v", base, err)
	}

	p1 := commit(t, b, e, "public", "<a>p1</a>", "public 1")
	s1 := commit(t, b, e, "secure", "<a>s1</a>", "secure 1")
	if ok, _ := b.IsMerged(ctx, p1.Hash); ok {
		t.Fatal("p1 ne devrait pas être intégré")
	}
	if base, _ := b.MergeBase(ctx); base != initial {
		t.Fatalf("base = %s", base)
	}

	pubBefore := tipOf(t, e, "public")
	m, err := b.MergePublicIntoSecure(ctx, []byte("<a>fusion</a>"), s1.Hash, p1.Hash, "Fusion", sync1)
	if err != nil {
		t.Fatal(err)
	}
	if !m.IsMerge() || m.Parents[0] != s1.Hash || m.Parents[1] != p1.Hash || m.Author != sync1 {
		t.Fatalf("%+v", m)
	}
	if tipOf(t, e, "secure") != m.Hash || tipOf(t, e, "public") != pubBefore {
		t.Fatal("seule secure doit avancer")
	}
	data, _, _ := b.ReadFile(ctx, "secure")
	if string(data) != "<a>fusion</a>" {
		t.Fatalf("%q", data)
	}
	if ok, _ := b.IsMerged(ctx, p1.Hash); !ok {
		t.Fatal("p1 devrait être intégré")
	}
	if base, _ := b.MergeBase(ctx); base != p1.Hash {
		t.Fatalf("base = %s", base)
	}
	if err := b.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	// l'historique public n'est pas pollué par secure
	pl, _ := b.Log(ctx, "public", 0, 50)
	for _, c := range pl {
		if c.Hash == m.Hash || c.Hash == s1.Hash {
			t.Fatal("commit secure visible dans public")
		}
	}
}

func TestMergePublicIntoSecureRejects(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	ctx := context.Background()
	p1 := commit(t, b, e, "public", "<a>p1</a>", "public 1")
	s1 := commit(t, b, e, "secure", "<a>s1</a>", "secure 1")
	initial := tipOf(t, e, "public~1")

	// secure a avancé depuis secureTip
	if _, err := b.MergePublicIntoSecure(ctx, []byte("<a/>"), initial, p1.Hash, "m", sync1); !errors.Is(err, ErrBaseMoved) {
		t.Fatalf("%v", err)
	}
	// un commit de secure n'est pas un commit public
	_, errSecret := b.MergePublicIntoSecure(ctx, []byte("<a/>"), s1.Hash, s1.Hash, "m", sync1)
	_, errMissing := b.MergePublicIntoSecure(ctx, []byte("<a/>"), s1.Hash, strings.Repeat("d", 40), "m", sync1)
	if !errors.Is(errSecret, ErrNotFound) || errSecret.Error() != errMissing.Error() {
		t.Fatalf("%v / %v", errSecret, errMissing)
	}
	for name, f := range map[string]func() error{
		"hash": func() error {
			_, err := b.MergePublicIntoSecure(ctx, []byte("<a/>"), "HEAD", p1.Hash, "m", sync1)
			return err
		},
		"message": func() error {
			_, err := b.MergePublicIntoSecure(ctx, []byte("<a/>"), s1.Hash, p1.Hash, "", sync1)
			return err
		},
		"vide": func() error { _, err := b.MergePublicIntoSecure(ctx, nil, s1.Hash, p1.Hash, "m", sync1); return err },
		"identité": func() error {
			_, err := b.MergePublicIntoSecure(ctx, []byte("<a/>"), s1.Hash, p1.Hash, "m", Identity{})
			return err
		},
	} {
		if err := f(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if tipOf(t, e, "secure") != s1.Hash {
		t.Fatal("un merge refusé a modifié secure")
	}
	if _, err := b.IsMerged(ctx, "pas-un-hash"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("%v", err)
	}
}

func TestMergeOperationsAreGuarded(t *testing.T) {
	e := newEnv(t)
	b := e.initialized(t)
	ctx := context.Background()
	tip := tipOf(t, e, "public")
	git(t, "-C", e.cfg.PublicDir, "checkout", "--detach")
	if _, err := b.MergeBase(ctx); !errors.Is(err, ErrBranchDrift) {
		t.Errorf("MergeBase: %v", err)
	}
	if _, err := b.IsMerged(ctx, tip); !errors.Is(err, ErrBranchDrift) {
		t.Errorf("IsMerged: %v", err)
	}
	if _, err := b.MergePublicIntoSecure(ctx, []byte("<a/>"), tip, tip, "m", sync1); !errors.Is(err, ErrBranchDrift) {
		t.Errorf("Merge: %v", err)
	}
}
