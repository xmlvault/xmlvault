package domain

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func ref(n *Node, name string, id int) *Node {
	n.Refs = append(n.Refs, Ref{Name: name, ID: uid(id)})
	return n
}

func TestRefsRoundTrip(t *testing.T) {
	d := baseDoc()
	ref(ref(d.Root.Children[2], "source", 2), "target", 4)
	out := mustMarshalDoc(t, d)
	if !strings.Contains(out, `vault:refs="source=`+uid(2)+` target=`+uid(4)+`"`) {
		t.Fatalf("sérialisation : %s", out)
	}
	back, err := Parse(strings.NewReader(out), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if got := back.Root.Children[2].Refs; !slices.Equal(got, d.Root.Children[2].Refs) {
		t.Fatalf("relu : %+v", got)
	}
}

func TestRefsParseRejectsInvalid(t *testing.T) {
	for _, v := range []string{
		"",
		"source",
		"source=pas-un-uuid",
		"target=" + uid(1) + " source=" + uid(2), // non trié
		"source=" + uid(1) + " source=" + uid(2), // dupliqué
	} {
		in := `<a xmlns:vault="urn:xmlvault:1" vault:refs="` + v + `"/>`
		if _, err := Parse(strings.NewReader(in), DefaultLimits()); !errors.Is(err, ErrInvalidVaultAttr) {
			t.Errorf("%q : %v", v, err)
		}
	}
}

func TestNormalizeRefsCannotBeForged(t *testing.T) {
	base := baseDoc()
	ref(base.Root.Children[2], "target", 2)
	cur := clone(base)
	cur.Root.Children[2].Refs = []Ref{{Name: "target", ID: uid(4)}} // modifiée par le client
	cur.Root.Children = append(cur.Root.Children, ref(&Node{Name: "item"}, "target", 2))
	rep := Normalize(cur, nil, base, OriginPublic, counter(100))
	if got := cur.Root.Children[2].Refs; !slices.Equal(got, []Ref{{Name: "target", ID: uid(2)}}) || rep.Restored != 1 {
		t.Fatalf("référence connue non restaurée : %+v %+v", got, rep)
	}
	if cur.Root.Children[3].Refs != nil {
		t.Fatal("un nœud neuf ne peut pas déclarer de référence")
	}
}

func TestAssignOrigins(t *testing.T) {
	base := oursDoc()
	markRetained(base.Root.Children[2])
	cur := clone(base)
	var clear func(n *Node)
	clear = func(n *Node) {
		n.Origin, n.Retained, n.Comments = "", false, nil
		for _, c := range n.Children {
			clear(c)
		}
	}
	clear(cur.Root)
	cur.Root.Children = append(cur.Root.Children, &Node{Name: "item", ID: uid(50)})
	if err := AssignOrigins(cur, nil, base, OriginSecure); err != nil {
		t.Fatal(err)
	}
	if findNode(cur.Root, uid(2)).Origin != OriginPublic || findNode(cur.Root, uid(7)).Origin != OriginSecure {
		t.Fatal("origines connues non restaurées")
	}
	if n := findNode(cur.Root, uid(6)); !n.Retained || !slices.Contains(n.Comments, RetainedComment) {
		t.Fatal("état conservé et commentaire non restaurés")
	}
	if findNode(cur.Root, uid(50)).Origin != OriginSecure {
		t.Fatal("un nœud neuf prend l'origine du dossier")
	}
	cur.Root.Children = append(cur.Root.Children, &Node{Name: "item", ID: uid(50)})
	if err := AssignOrigins(cur, nil, base, OriginSecure); !errors.Is(err, ErrInvalidModel) {
		t.Fatalf("id dupliqué : %v", err)
	}
}

func TestDropDanglingRefs(t *testing.T) {
	d := oursDoc()
	ref(ref(findNode(d.Root, uid(7)), "source", 4), "target", 99)
	if n := DropDanglingRefs(d); n != 1 {
		t.Fatalf("retirées : %d", n)
	}
	if got := findNode(d.Root, uid(7)).Refs; !slices.Equal(got, []Ref{{Name: "source", ID: uid(4)}}) {
		t.Fatalf("%+v", got)
	}
}

// edgeDocs : ours = baseDoc + flèche secure 30 (sous la racine, après item 6)
// qui référence item 6 ; theirs supprime item 6.
func edgeDocs() (base, ours, theirs *Document) {
	base = baseDoc()
	ours = clone(base)
	ours.Root.Children = append(ours.Root.Children, ref(ref(nd("edge", 30, OriginSecure), "source", 2), "target", 6))
	theirs = clone(base)
	theirs.Root.Children = theirs.Root.Children[:2]
	return
}

func TestMergeReferenceToDeletedNodeIsOrphan(t *testing.T) {
	base, ours, theirs := edgeDocs()
	merged, orphans, err := MergePublic(base, ours, theirs)
	if err != nil {
		t.Fatal(err)
	}
	if len(orphans) != 1 {
		t.Fatalf("orphelins : %+v", orphans)
	}
	o := orphans[0]
	if o.Node.ID != uid(30) || o.Reason != OrphanRefDeleted || o.AncestorID != uid(6) || !slices.Equal(o.Refs, []string{uid(6)}) || o.ParentID != uid(1) {
		t.Fatalf("%+v", o)
	}
	if findNode(merged.Root, uid(30)) != nil {
		t.Fatal("la flèche orpheline doit être détachée")
	}
	if CheckSecureResult(merged, theirs) != nil {
		t.Fatal("le résultat sans la flèche est cohérent")
	}
}

func TestResolveReferenceKeep(t *testing.T) {
	base, ours, theirs := edgeDocs()
	merged, orphans, _ := MergePublic(base, ours, theirs)
	if err := ResolveOrphans(merged, ours, orphans, DefaultDecisions(orphans)); err != nil {
		t.Fatal(err)
	}
	kept := findNode(merged.Root, uid(6))
	if kept == nil || !kept.Retained || kept.Origin != OriginPublic {
		t.Fatal("le nœud référencé doit être conservé")
	}
	ids := []string{}
	for _, c := range merged.Root.Children {
		ids = append(ids, c.ID)
	}
	if !slices.Equal(ids, []string{uid(2), uid(4), uid(6), uid(30)}) {
		t.Fatalf("ordre : %v", ids)
	}
	if err := CheckSecureResult(merged, theirs); err != nil {
		t.Fatal(err)
	}
	// une nouvelle fusion ne change plus rien
	again, orphans, err := MergePublic(theirs, merged, theirs)
	if err != nil || len(orphans) != 0 || len(mustDiff(t, merged, again)) != 0 {
		t.Fatalf("%v %+v", err, orphans)
	}
}

func TestResolveReferenceAcceptDeletionAndMove(t *testing.T) {
	base, ours, theirs := edgeDocs()
	merged, orphans, _ := MergePublic(base, ours, theirs)
	err := ResolveOrphans(clone(merged), ours, orphans, []Decision{{OrphanID: uid(30), Kind: DecideMove}})
	if !errors.Is(err, ErrDecision) {
		t.Fatalf("déplacer une flèche orpheline : %v", err)
	}
	if err := ResolveOrphans(merged, ours, orphans, []Decision{{OrphanID: uid(30), Kind: DecideAcceptDeletion}}); err != nil {
		t.Fatal(err)
	}
	if findNode(merged.Root, uid(30)) != nil || findNode(merged.Root, uid(6)) != nil {
		t.Fatal("suppression acceptée : ni flèche ni nœud conservé")
	}
	if err := CheckSecureResult(merged, theirs); err != nil {
		t.Fatal(err)
	}
}

// Une flèche secure vers un nœud secure lui-même orphelin dépend de la
// décision prise pour ce nœud.
func TestReferenceToOrphanedSecureNode(t *testing.T) {
	base := baseDoc()
	ours := oursDoc() // note 7 sous item 2
	ours.Root.Children = append(ours.Root.Children, ref(nd("edge", 30, OriginSecure), "target", 7))
	theirs := clone(base)
	theirs.Root.Children = theirs.Root.Children[1:] // item 2 supprimé
	merged, orphans, err := MergePublic(base, ours, theirs)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(OrphanIDs(orphans), []string{uid(7), uid(30)}) {
		t.Fatalf("%+v", orphans)
	}
	for _, o := range orphans {
		if o.Node.ID == uid(30) && (o.Reason != OrphanRefDeleted || o.AncestorID != uid(7)) {
			t.Fatalf("%+v", o)
		}
	}

	bad := clone(merged)
	if err := ResolveOrphans(bad, ours, orphans, []Decision{{OrphanID: uid(7), Kind: DecideAcceptDeletion}, {OrphanID: uid(30), Kind: DecideKeep}}); err != nil {
		t.Fatal(err)
	}
	if err := CheckSecureResult(bad, theirs); !errors.Is(err, ErrDecision) {
		t.Fatalf("flèche gardée vers une note supprimée : %v", err)
	}

	if err := ResolveOrphans(merged, ours, orphans, DefaultDecisions(orphans)); err != nil {
		t.Fatal(err)
	}
	if err := CheckSecureResult(merged, theirs); err != nil {
		t.Fatal(err)
	}
	if findNode(merged.Root, uid(2)) == nil || !findNode(merged.Root, uid(2)).Retained || findNode(merged.Root, uid(30)) == nil {
		t.Fatal("conservation incomplète")
	}
}

func TestMergeRejectsIDCollision(t *testing.T) {
	base := baseDoc()
	ours := oursDoc()
	theirs := clone(base)
	theirs.Root.Children = append(theirs.Root.Children, nd("item", 20, OriginPublic)) // 20 : note secure
	if _, _, err := MergePublic(base, ours, theirs); !errors.Is(err, ErrInvalidModel) {
		t.Fatalf("collision d'identifiants : %v", err)
	}
}
