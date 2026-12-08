package domain

import (
	"math/rand"
	"testing"
)

func mustMarshalDoc(t *testing.T, d *Document) string {
	t.Helper()
	b, err := Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ours : baseDoc + notes secure 7 (sous item 2, avec enfant 8) et 20 (sous item 4).
func oursDoc() *Document {
	d := baseDoc()
	d.Root.Children[0].Children = append(d.Root.Children[0].Children, nd("note", 7, OriginSecure, nd("sub", 8, OriginSecure)))
	d.Root.Children[1].Children = append(d.Root.Children[1].Children, nd("note", 20, OriginSecure))
	return d
}

func TestPublicView(t *testing.T) {
	v := PublicView(oursDoc())
	if mustMarshalDoc(t, v) != mustMarshalDoc(t, baseDoc()) {
		t.Fatal("la vue publique doit égaler le document public")
	}
}

func TestMergePublicApplies(t *testing.T) {
	pubBase := baseDoc()
	theirs := clone(pubBase)
	theirs.Root.Children[0].Children[0].Text = "x2"                                                                 // modification
	theirs.Root.Children = append(theirs.Root.Children[:2:2], nd("item", 9, OriginPublic), theirs.Root.Children[2]) // ajout entre 4 et 6
	theirs.Root.Children = append(theirs.Root.Children[:3], theirs.Root.Children[4:]...)                            // suppression de item 6
	merged, orphans, err := MergePublic(pubBase, oursDoc(), theirs)
	if err != nil || len(orphans) != 0 {
		t.Fatalf("%v %+v", err, orphans)
	}
	if mustMarshalDoc(t, PublicView(merged)) != mustMarshalDoc(t, theirs) {
		t.Fatal("squelette public différent de public")
	}
	for _, id := range []int{7, 8, 20} {
		if findNode(merged.Root, uid(id)) == nil {
			t.Fatalf("nœud secure %d perdu", id)
		}
	}
	if findNode(merged.Root, uid(3)).Text != "x2" || findNode(merged.Root, uid(9)) == nil || findNode(merged.Root, uid(6)) != nil {
		t.Fatal("changements publics non appliqués")
	}
}

func TestMergePublicMoveCarriesSecureChildren(t *testing.T) {
	pubBase := baseDoc()
	theirs := clone(pubBase)
	moved := theirs.Root.Children[0] // item 2 déplacé sous item 4
	theirs.Root.Children = theirs.Root.Children[1:]
	theirs.Root.Children[0].Children = append(theirs.Root.Children[0].Children, moved)
	merged, orphans, err := MergePublic(pubBase, oursDoc(), theirs)
	if err != nil || len(orphans) != 0 {
		t.Fatalf("%v %+v", err, orphans)
	}
	item2 := findNode(merged.Root, uid(2))
	if item2 == nil || findNode(item2, uid(7)) == nil || findNode(item2, uid(8)) == nil {
		t.Fatal("les nœuds secure doivent suivre leur parent déplacé")
	}
	if p := findNode(merged.Root, uid(4)); findNode(p, uid(2)) == nil {
		t.Fatal("item 2 devrait être sous item 4")
	}
}

func TestMergePublicOrphans(t *testing.T) {
	pubBase := baseDoc()
	t.Run("suppression d'un ancêtre public", func(t *testing.T) {
		theirs := clone(pubBase)
		theirs.Root.Children = theirs.Root.Children[1:] // item 2 (avec name 3) supprimé
		merged, orphans, err := MergePublic(pubBase, oursDoc(), theirs)
		if err != nil {
			t.Fatal(err)
		}
		if len(orphans) != 1 || orphans[0].Node.ID != uid(7) || orphans[0].Reason != OrphanAncestorDeleted ||
			orphans[0].AncestorID != uid(2) || orphans[0].Path != "/catalog/item[1]/note[1]" {
			t.Fatalf("%+v", orphans)
		}
		if findNode(orphans[0].Node, uid(8)) == nil {
			t.Fatal("le sous-arbre secure doit rester attaché à l'orphelin")
		}
		if findNode(merged.Root, uid(7)) != nil || findNode(merged.Root, uid(2)) != nil || findNode(merged.Root, uid(20)) == nil {
			t.Fatal("résultat incorrect")
		}
	})
	t.Run("parent devenu texte", func(t *testing.T) {
		theirs := clone(pubBase)
		theirs.Root.Children[1].Children = nil
		theirs.Root.Children[1].Text = "plus d'enfants"
		_, orphans, err := MergePublic(pubBase, oursDoc(), theirs)
		if err != nil || len(orphans) != 1 || orphans[0].Node.ID != uid(20) || orphans[0].Reason != OrphanBecameText {
			t.Fatalf("%v %+v", err, orphans)
		}
	})
	t.Run("racine remplacée", func(t *testing.T) {
		theirs := doc(nd("catalog", 99, OriginPublic, nd("item", 98, OriginPublic)))
		merged, orphans, err := MergePublic(pubBase, oursDoc(), theirs)
		if err != nil {
			t.Fatal(err)
		}
		if len(orphans) != 2 || merged.Root.ID != uid(99) {
			t.Fatalf("%+v", orphans)
		}
		for _, o := range orphans {
			if o.Reason != OrphanRootReplaced {
				t.Fatalf("%+v", o)
			}
		}
	})
}

func TestReattachOrphans(t *testing.T) {
	pubBase := baseDoc()
	ours := oursDoc()
	theirs := clone(pubBase)
	theirs.Root.Children = theirs.Root.Children[1:]
	merged, orphans, err := MergePublic(pubBase, ours, theirs)
	if err != nil {
		t.Fatal(err)
	}
	re, err := ReattachOrphans(merged, ours, orphans)
	if err != nil || len(re) != 1 || re[0].ParentID != uid(1) {
		t.Fatalf("%v %+v", err, re)
	}
	if n := findNode(merged.Root, uid(7)); n == nil || findNode(n, uid(8)) == nil {
		t.Fatal("orphelin non rattaché")
	}
	if _, err := Marshal(merged); err != nil {
		t.Fatal(err)
	}
}

func TestMergePublicPreconditions(t *testing.T) {
	pubBase := baseDoc()
	t.Run("secure a modifié un nœud public", func(t *testing.T) {
		ours := oursDoc()
		ours.Root.Children[0].Children[0].Text = "triché"
		if _, _, err := MergePublic(pubBase, ours, clone(pubBase)); err == nil {
			t.Fatal("accepté")
		}
	})
	t.Run("public contient un nœud secure", func(t *testing.T) {
		if _, _, err := MergePublic(pubBase, oursDoc(), oursDoc()); err == nil {
			t.Fatal("accepté")
		}
	})
	t.Run("sans base", func(t *testing.T) {
		if _, _, err := MergePublic(nil, oursDoc(), clone(pubBase)); err != nil {
			t.Fatal(err)
		}
	})
}

func TestMergePublicRandomized(t *testing.T) {
	r := rand.New(rand.NewSource(11))
	full := bigBase()
	pubBase := PublicView(full)
	for iter := 0; iter < 3000; iter++ {
		n := 0
		ours := clone(full)
		for k, m := 0, r.Intn(5); k < m; k++ {
			mutate(r, ours, &n)
		}
		Normalize(ours, nil, full, OriginSecure, counter(1000+iter*500))
		if _, err := EnforceSecureRights(full, ours); err != nil {
			t.Fatal(err)
		}
		theirs := clone(pubBase)
		for k, m := 0, 1+r.Intn(5); k < m; k++ {
			mutate(r, theirs, &n)
		}
		Normalize(theirs, nil, pubBase, OriginPublic, counter(100000+iter*500))

		merged, orphans, err := MergePublic(pubBase, ours, theirs)
		if err != nil {
			t.Fatalf("iter %d: %v", iter, err)
		}
		if mustMarshalDoc(t, PublicView(merged)) != mustMarshalDoc(t, theirs) {
			t.Fatalf("iter %d: squelette public différent de public", iter)
		}
		// chaque nœud secure de ours est dans merged ou dans un orphelin
		inOrphan := map[string]bool{}
		for _, o := range orphans {
			secureIDs(o.Node, inOrphan)
		}
		oursSec, mergedSec := map[string]bool{}, map[string]bool{}
		secureIDs(ours.Root, oursSec)
		secureIDs(merged.Root, mergedSec)
		for id := range oursSec {
			if !mergedSec[id] && !inOrphan[id] {
				t.Fatalf("iter %d: nœud secure %s perdu", iter, id)
			}
			if mergedSec[id] && inOrphan[id] {
				t.Fatalf("iter %d: nœud secure %s dupliqué", iter, id)
			}
		}
		for id := range mergedSec {
			if !oursSec[id] {
				t.Fatalf("iter %d: nœud secure %s inventé", iter, id)
			}
		}
		if _, err := Marshal(merged); err != nil {
			t.Fatalf("iter %d: %v", iter, err)
		}
		// rattachement : plus aucun nœud perdu
		if len(orphans) > 0 {
			if _, err := ReattachOrphans(merged, ours, orphans); err != nil {
				t.Fatalf("iter %d: %v", iter, err)
			}
			again := map[string]bool{}
			secureIDs(merged.Root, again)
			if len(again) != len(oursSec) {
				t.Fatalf("iter %d: %d nœuds secure après rattachement, attendu %d", iter, len(again), len(oursSec))
			}
			if _, err := Marshal(merged); err != nil {
				t.Fatalf("iter %d: %v", iter, err)
			}
		}
	}
}
