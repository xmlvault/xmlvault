package domain

import (
	"math/rand"
	"testing"
)

func findNode(n *Node, id string) *Node {
	if n.ID == id {
		return n
	}
	for _, c := range n.Children {
		if f := findNode(c, id); f != nil {
			return f
		}
	}
	return nil
}

func secureIDs(n *Node, into map[string]bool) {
	if n.Origin == OriginSecure {
		into[n.ID] = true
	}
	for _, c := range n.Children {
		secureIDs(c, into)
	}
}

func checkRestoreInvariants(t *testing.T, target, head, res *Document, skipped []Change) {
	t.Helper()
	cs, err := Diff(head, res)
	if err != nil {
		t.Fatal(err)
	}
	view, err := newRightsView(head, res)
	if err != nil {
		t.Fatal(err)
	}
	if v := view.violations(cs); len(v) > 0 {
		t.Fatalf("changement public: %+v", v[0])
	}
	for _, c := range cs {
		if c.Kind == Added && c.New.Origin != OriginSecure {
			t.Fatalf("ajout non secure: %+v", c)
		}
	}
	tsec, rsec, skip := map[string]bool{}, map[string]bool{}, map[string]bool{}
	secureIDs(target.Root, tsec)
	secureIDs(res.Root, rsec)
	for _, s := range skipped {
		skip[s.ID] = true
	}
	for id := range rsec {
		if !tsec[id] && findNode(head.Root, id) == nil {
			t.Fatalf("nœud secure %s absent de la version", id)
		}
	}
	for id := range tsec {
		if findNode(res.Root, id) == nil && !skip[id] {
			t.Fatalf("nœud secure %s ni rétabli ni signalé", id)
		}
	}
	if _, err := Marshal(res); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreSecureBasics(t *testing.T) {
	target := secureBase() // note 7 (secure) sous item 2
	target.Root.Children[0].Children[1].Text = "v1"

	head := clone(target)
	head.Root.Children[0].Children[1].Text = "v2"                                                     // secure modifié
	head.Root.Children[0].Children[0].Text = "x2"                                                     // public modifié (commit public mergé)
	head.Root.Children[2].Children = []*Node{nd("note", 8, OriginSecure)}                             // secure ajouté
	head.Root.Children[1].Children = append(head.Root.Children[1].Children, nd("p", 9, OriginPublic)) // public ajouté

	res, skipped, err := RestoreSecure(target, head)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 0 {
		t.Fatalf("%+v", skipped)
	}
	if findNode(res.Root, uid(7)).Text != "v1" {
		t.Fatal("secure non restauré")
	}
	if findNode(res.Root, uid(3)).Text != "x2" || findNode(res.Root, uid(9)) == nil {
		t.Fatal("contenu public de head perdu")
	}
	if findNode(res.Root, uid(8)) != nil {
		t.Fatal("nœud secure postérieur conservé")
	}
	checkRestoreInvariants(t, target, head, res, skipped)
}

func TestRestoreSecureReinsertsDeletedSecureNode(t *testing.T) {
	target := secureBase()
	head := clone(target)
	head.Root.Children[0].Children = head.Root.Children[0].Children[:1] // note 7 supprimée
	res, skipped, err := RestoreSecure(target, head)
	if err != nil || len(skipped) != 0 {
		t.Fatalf("%v %+v", err, skipped)
	}
	if n := findNode(res.Root, uid(7)); n == nil || n.Origin != OriginSecure {
		t.Fatal("note non rétablie")
	}
	checkRestoreInvariants(t, target, head, res, skipped)
}

func TestRestoreSecureSkipsWhenPublicParentGone(t *testing.T) {
	target := secureBase()
	head := clone(target)
	head.Root.Children = head.Root.Children[1:] // item 2 (parent de note 7) n'existe plus dans head
	res, skipped, err := RestoreSecure(target, head)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 1 || skipped[0].ID != uid(7) {
		t.Fatalf("%+v", skipped)
	}
	if findNode(res.Root, uid(2)) != nil {
		t.Fatal("le nœud public supprimé dans head ne doit pas revenir")
	}
	checkRestoreInvariants(t, target, head, res, skipped)
}

func TestRestoreSecureDropsSecureChildrenOfLaterPublicNode(t *testing.T) {
	target := baseDoc()
	head := clone(target)
	newPub := nd("extra", 20, OriginPublic, nd("mine", 21, OriginSecure))
	head.Root.Children = append(head.Root.Children, newPub)
	res, _, err := RestoreSecure(target, head)
	if err != nil {
		t.Fatal(err)
	}
	if findNode(res.Root, uid(20)) == nil {
		t.Fatal("nœud public perdu")
	}
	if findNode(res.Root, uid(21)) != nil {
		t.Fatal("nœud secure postérieur à la version conservé")
	}
}

func TestRestoreSecureIdentity(t *testing.T) {
	d := secureBase()
	res, skipped, err := RestoreSecure(d, clone(d))
	if err != nil || len(skipped) != 0 {
		t.Fatal(err)
	}
	if cs := mustDiff(t, d, res); len(cs) != 0 {
		t.Fatalf("%+v", cs)
	}
}

func TestRestoreSecureRandomized(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	h0 := bigBase()
	for iter := 0; iter < 2000; iter++ {
		// T : état atteignable par des éditions secure à partir de h0
		target := clone(h0)
		n := 0
		for k, m := 0, 1+r.Intn(4); k < m; k++ {
			mutate(r, target, &n)
		}
		Normalize(target, nil, h0, OriginSecure, counter(1000+iter*500))
		if _, err := EnforceSecureRights(h0, target); err != nil {
			t.Fatal(err)
		}
		// H : T puis éditions publiques et secure
		head := clone(target)
		for k, m := 0, 1+r.Intn(4); k < m; k++ {
			mutate(r, head, &n)
		}
		lvl := OriginPublic
		if r.Intn(2) == 0 {
			lvl = OriginSecure
		}
		Normalize(head, nil, target, lvl, counter(100000+iter*500))
		if lvl == OriginSecure {
			if _, err := EnforceSecureRights(target, head); err != nil {
				t.Fatal(err)
			}
		}
		res, skipped, err := RestoreSecure(target, head)
		if err != nil {
			t.Fatalf("iter %d: %v", iter, err)
		}
		checkRestoreInvariants(t, target, head, res, skipped)
	}
}

func TestSummarize(t *testing.T) {
	cs := []Change{
		{Kind: Added, Root: true}, {Kind: Added}, {Kind: Added},
		{Kind: Modified}, {Kind: Modified},
		{Kind: Removed, Root: true}, {Kind: Moved},
	}
	if got := Summarize(cs); got != "1 ajout(s), 2 modification(s), 1 suppression(s), 1 déplacement(s)" {
		t.Fatal(got)
	}
	if Summarize(nil) != "aucun changement" {
		t.Fatal("vide")
	}
}
