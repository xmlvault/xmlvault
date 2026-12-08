package domain

import (
	"testing"
)

// secureBase : base de la branche secure = public + un nœud secure (7) sous item 2.
func secureBase() *Document {
	d := baseDoc()
	d.Root.Children[0].Children = append(d.Root.Children[0].Children, nd("note", 7, OriginSecure))
	return d
}

func enforce(t *testing.T, base, cur *Document) []Change {
	t.Helper()
	rev, err := EnforceSecureRights(base, cur)
	if err != nil {
		t.Fatalf("EnforceSecureRights: %v", err)
	}
	// invariant : plus aucun changement interdit, et le résultat est sérialisable
	view, err := newRightsView(base, cur)
	if err != nil {
		t.Fatal(err)
	}
	if v := view.violations(mustDiff(t, base, cur)); len(v) > 0 {
		t.Fatalf("changement interdit subsistant: %+v", v[0])
	}
	if _, err := Marshal(cur); err != nil {
		t.Fatalf("résultat non sérialisable: %v", err)
	}
	return rev
}

func TestRightsAllowsSecureEdits(t *testing.T) {
	base := secureBase()
	cur := clone(base)
	cur.Root.Children[0].Children[1].Text = "ma note"                                                  // modifie un nœud secure
	cur.Root.Children[1].Children = append(cur.Root.Children[1].Children, nd("note", 8, OriginSecure)) // ajout sous un parent public
	rev := enforce(t, base, cur)
	if len(rev) != 0 {
		t.Fatalf("rien à annuler: %+v", rev)
	}
	if cur.Root.Children[0].Children[1].Text != "ma note" || len(cur.Root.Children[1].Children) != 2 {
		t.Fatal("modifications secure perdues")
	}
}

func TestRightsAllowsDeletingSecureNode(t *testing.T) {
	base := secureBase()
	cur := clone(base)
	cur.Root.Children[0].Children = cur.Root.Children[0].Children[:1]
	if rev := enforce(t, base, cur); len(rev) != 0 || len(cur.Root.Children[0].Children) != 1 {
		t.Fatalf("%+v", rev)
	}
}

func TestRightsRevertsPublicModification(t *testing.T) {
	base := secureBase()
	cur := clone(base)
	cur.Root.Children[0].Children[0].Text = "piraté"         // public
	attr(cur.Root.Children[1], "sku", "B2")                  // public
	cur.Root.Children[0].Children[1].Text = "ma note secure" // secure : conservé
	rev := enforce(t, base, cur)
	if len(rev) != 2 {
		t.Fatalf("%+v", rev)
	}
	if cur.Root.Children[0].Children[0].Text != "x" || cur.Root.Children[1].Attr("sku") != "" {
		t.Fatal("contenu public non restauré")
	}
	if cur.Root.Children[0].Children[1].Text != "ma note secure" {
		t.Fatal("modification secure perdue")
	}
}

func TestRightsRestoresRemovedPublicLeaf(t *testing.T) {
	base := secureBase()
	cur := clone(base)
	cur.Root.Children = cur.Root.Children[:2] // retire item 6, en dernière position
	rev := enforce(t, base, cur)
	if len(rev) != 1 || len(cur.Root.Children) != 3 || cur.Root.Children[2].ID != uid(6) {
		t.Fatalf("%+v %+v", rev, cur.Root.Children)
	}
}

func TestRightsRestoresRemovedPublicSubtreeWithSecureChild(t *testing.T) {
	base := secureBase()
	cur := clone(base)
	cur.Root.Children = cur.Root.Children[1:] // retire item 2 : name 3 (public) et note 7 (secure)
	rev := enforce(t, base, cur)
	if len(rev) == 0 {
		t.Fatal("annulation attendue")
	}
	it := cur.Root.Children[0]
	if it.ID != uid(2) || len(it.Children) != 2 || it.Children[0].ID != uid(3) || it.Children[1].ID != uid(7) {
		t.Fatalf("sous-arbre non restauré: %+v", it)
	}
}

func TestRightsRevertsMoveOfPublicNode(t *testing.T) {
	base := secureBase()
	cur := clone(base)
	n := cur.Root.Children[1].Children[0] // name 5 déplacé sous item 6
	cur.Root.Children[1].Children = nil
	cur.Root.Children[2].Children = []*Node{n}
	enforce(t, base, cur)
	if len(cur.Root.Children[1].Children) != 1 || cur.Root.Children[1].Children[0].ID != uid(5) || len(cur.Root.Children[2].Children) != 0 {
		t.Fatal("déplacement non annulé")
	}
}

func TestRightsRevertsReorderKeepsSecureSlot(t *testing.T) {
	base := baseDoc()
	cur := clone(base)
	sec := nd("item", 9, OriginSecure)
	c := cur.Root.Children
	cur.Root.Children = []*Node{c[2], sec, c[1], c[0]} // 6,9,4,2
	enforce(t, base, cur)
	var ids []string
	for _, ch := range cur.Root.Children {
		ids = append(ids, ch.ID)
	}
	want := []string{uid(2), uid(9), uid(4), uid(6)}
	// ordre public 2,4,6 rétabli ; le nœud secure reste après le 1er emplacement public
	pub := []string{}
	for _, id := range ids {
		if id != uid(9) {
			pub = append(pub, id)
		}
	}
	if pub[0] != uid(2) || pub[1] != uid(4) || pub[2] != uid(6) || len(ids) != 4 {
		t.Fatalf("ordre = %v (attendu public 2,4,6 ; ex. %v)", ids, want)
	}
}

func TestRightsRootReplaced(t *testing.T) {
	base := secureBase()
	cur := doc(nd("catalog", 50, OriginSecure, nd("item", 51, OriginSecure)))
	rev := enforce(t, base, cur)
	if len(rev) == 0 {
		t.Fatal("annulation attendue")
	}
	if cur.Root.ID != uid(1) || len(cur.Root.Children) != 3 {
		t.Fatalf("base non restaurée: %+v", cur.Root)
	}
}

func TestRightsTextNodeGainingSecureChild(t *testing.T) {
	base := secureBase() // name 3 est un nœud texte public
	cur := clone(base)
	nm := cur.Root.Children[0].Children[0]
	nm.Text = "" // retire le texte public...
	nm.Children = []*Node{nd("note", 10, OriginSecure)}
	rev := enforce(t, base, cur)
	if nm.Text != "x" || len(nm.Children) != 0 || len(rev) < 2 {
		t.Fatalf("%+v %+v", nm, rev)
	}
}

func TestRightsRejectsPublicAdded(t *testing.T) {
	base := secureBase()
	cur := clone(base)
	cur.Root.Children = append(cur.Root.Children, nd("item", 11, OriginPublic))
	if _, err := EnforceSecureRights(base, cur); err == nil {
		t.Fatal("ajout public dans secure accepté")
	}
}

func TestRightsIdempotent(t *testing.T) {
	base := secureBase()
	cur := clone(base)
	cur.Root.Children = cur.Root.Children[1:]
	enforce(t, base, cur)
	if rev := enforce(t, base, cur); len(rev) != 0 {
		t.Fatalf("second passage: %+v", rev)
	}
}

// Régression : déplacer un nœud secure entre des nœuds publics ne doit ni
// échouer ni être pris pour un déplacement de nœud public.
func TestRightsSecureMoveAmongPublicSiblings(t *testing.T) {
	base := doc(nd("catalog", 1, OriginPublic,
		nd("item", 2, OriginPublic), nd("item", 3, OriginPublic),
		nd("mine", 4, OriginSecure),
		nd("item", 5, OriginPublic)))
	cur := clone(base)
	c := cur.Root.Children
	cur.Root.Children = []*Node{c[2], c[0], c[1], c[3]} // « mine » passe en tête
	if rev := enforce(t, base, cur); len(rev) != 0 {
		t.Fatalf("rien à annuler: %+v", rev)
	}
	if cur.Root.Children[0].ID != uid(4) {
		t.Fatal("déplacement du nœud secure perdu")
	}
	// et dans l'autre sens : un nœud public qui passe derrière les autres reste interdit
	cur2 := clone(base)
	c = cur2.Root.Children
	cur2.Root.Children = []*Node{c[1], c[0], c[2], c[3]} // 3, 2 : ordre public inversé
	if rev := enforce(t, base, cur2); len(rev) == 0 {
		t.Fatal("la permutation de nœuds publics doit être annulée")
	}
}
