package domain

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// conflictCase : public supprime item 2, qui porte la note secure 7 (enfant 8).
func conflictCase(t *testing.T) (ours, theirs, merged *Document, orphans []Orphan) {
	t.Helper()
	ours = oursDoc()
	theirs = baseDoc()
	theirs.Root.Children = theirs.Root.Children[1:]
	merged, orphans, err := MergePublic(baseDoc(), ours, theirs)
	if err != nil || len(orphans) != 1 || orphans[0].Node.ID != uid(7) || orphans[0].AncestorID != uid(2) {
		t.Fatalf("%v %+v", err, orphans)
	}
	return
}

func resolve(t *testing.T, ds ...Decision) (res, ours, theirs *Document) {
	t.Helper()
	ours, theirs, merged, orphans := conflictCase(t)
	if err := ResolveOrphans(merged, ours, orphans, ds); err != nil {
		t.Fatal(err)
	}
	if err := CheckSecureResult(merged, theirs); err != nil {
		t.Fatalf("%v\n%s", err, mustMarshalDoc(t, merged))
	}
	return merged, ours, theirs
}

func byID(d *Document) map[string]*Node {
	m := map[string]*Node{}
	collect(d.Root, m)
	return m
}

func TestResolveKeepRetainsAncestor(t *testing.T) {
	res, _, theirs := resolve(t, Decision{OrphanID: uid(7), Kind: DecideKeep})
	n := byID(res)
	item := n[uid(2)]
	if item == nil || !item.Retained || item.Origin != OriginPublic || !slices.Contains(item.Comments, RetainedComment) {
		t.Fatalf("%+v", item)
	}
	if res.Root.Children[0] != item {
		t.Fatal("le nœud conservé doit garder sa place")
	}
	if n[uid(7)] == nil || n[uid(8)] == nil || n[uid(7)].Origin != OriginSecure {
		t.Fatal("sous-arbre secure perdu")
	}
	if n[uid(3)] != nil {
		t.Fatal("les nœuds publics supprimés sans contenu secure ne sont pas conservés")
	}
	if mustMarshalDoc(t, PublicView(res)) != mustMarshalDoc(t, theirs) {
		t.Fatal("la vue publique doit rester égale à public")
	}
	out := mustMarshalDoc(t, res)
	for _, want := range []string{`vault:retained="true"`, "<!-- conservé : utilisé par un niveau supérieur -->"} {
		if !strings.Contains(out, want) {
			t.Fatalf("%q absent de\n%s", want, out)
		}
	}
}

func TestRetainedSurvivesLaterMerges(t *testing.T) {
	res, _, theirs := resolve(t, Decision{OrphanID: uid(7), Kind: DecideKeep})
	// nouvelle modification publique sans rapport
	theirs2 := clone(theirs)
	theirs2.Root.Children[0].Children[0].Text = "y2"
	again, orphans, err := MergePublic(theirs, res, theirs2)
	if err != nil || len(orphans) != 0 {
		t.Fatalf("%v %+v", err, orphans)
	}
	if n := byID(again)[uid(2)]; n == nil || !n.Retained || byID(again)[uid(7)] == nil {
		t.Fatal("le nœud conservé doit survivre aux fusions suivantes")
	}
	if err := CheckSecureResult(again, theirs2); err != nil {
		t.Fatal(err)
	}
}

func TestRetainedBecomesPublicAgainWhenRestored(t *testing.T) {
	res, _, theirs := resolve(t, Decision{OrphanID: uid(7), Kind: DecideKeep})
	restored := baseDoc() // public restaure item 2 (mêmes ids)
	again, orphans, err := MergePublic(theirs, res, restored)
	if err != nil || len(orphans) != 0 {
		t.Fatalf("%v %+v", err, orphans)
	}
	n := byID(again)
	if it := n[uid(2)]; it == nil || it.Retained || len(it.Comments) != 0 {
		t.Fatalf("%+v", it)
	}
	if n[uid(3)] == nil || n[uid(7)] == nil {
		t.Fatal("contenu public ou secure manquant")
	}
	if mustMarshalDoc(t, PublicView(again)) != mustMarshalDoc(t, restored) {
		t.Fatal("squelette public incorrect")
	}
}

func TestResolveAcceptDeletion(t *testing.T) {
	res, _, theirs := resolve(t, Decision{OrphanID: uid(7), Kind: DecideAcceptDeletion})
	n := byID(res)
	if n[uid(2)] != nil || n[uid(7)] != nil || n[uid(8)] != nil {
		t.Fatal("le sous-arbre doit être supprimé")
	}
	if n[uid(20)] == nil {
		t.Fatal("les autres nœuds secure sont conservés")
	}
	if mustMarshalDoc(t, PublicView(res)) != mustMarshalDoc(t, theirs) {
		t.Fatal("vue publique")
	}
}

func TestResolveMove(t *testing.T) {
	res, _, _ := resolve(t, Decision{OrphanID: uid(7), Kind: DecideMove, TargetID: uid(4)})
	item4 := byID(res)[uid(4)]
	if last := item4.Children[len(item4.Children)-1]; last.ID != uid(7) || len(last.Children) != 1 {
		t.Fatalf("%+v", item4.Children)
	}
	res, _, _ = resolve(t, Decision{OrphanID: uid(7), Kind: DecideMove})
	if last := res.Root.Children[len(res.Root.Children)-1]; last.ID != uid(7) {
		t.Fatal("sans cible : plus proche ancêtre présent (la racine)")
	}
}

func TestResolveKeepNestedChain(t *testing.T) {
	ours := baseDoc()
	ours.Root.Children[0].Children = append(ours.Root.Children[0].Children,
		nd("group", 30, OriginPublic, nd("note", 31, OriginSecure)), nd("group", 32, OriginPublic))
	pubBase := PublicView(ours)
	theirs := clone(pubBase)
	theirs.Root.Children = theirs.Root.Children[1:]
	merged, orphans, err := MergePublic(pubBase, ours, theirs)
	if err != nil || len(orphans) != 1 {
		t.Fatalf("%v %+v", err, orphans)
	}
	if err := ResolveOrphans(merged, ours, orphans, DefaultDecisions(orphans)); err != nil {
		t.Fatal(err)
	}
	n := byID(merged)
	if !n[uid(2)].Retained || !n[uid(30)].Retained || n[uid(31)] == nil || n[uid(32)] != nil || n[uid(3)] != nil {
		t.Fatal(mustMarshalDoc(t, merged))
	}
	if err := CheckSecureResult(merged, theirs); err != nil {
		t.Fatal(err)
	}
}

func TestResolveRejectsBadDecisions(t *testing.T) {
	cases := map[string][]Decision{
		"aucune décision":  nil,
		"nœud inconnu":     {{OrphanID: uid(7), Kind: DecideKeep}, {OrphanID: uid(99), Kind: DecideKeep}},
		"doublon":          {{OrphanID: uid(7), Kind: DecideKeep}, {OrphanID: uid(7), Kind: DecideMove}},
		"type inconnu":     {{OrphanID: uid(7), Kind: "drop"}},
		"cible absente":    {{OrphanID: uid(7), Kind: DecideMove, TargetID: uid(2)}},
		"cible texte":      {{OrphanID: uid(7), Kind: DecideMove, TargetID: uid(5)}},
		"cible sur keep":   {{OrphanID: uid(7), Kind: DecideKeep, TargetID: uid(4)}},
		"cible sur delete": {{OrphanID: uid(7), Kind: DecideAcceptDeletion, TargetID: uid(4)}},
	}
	for name, ds := range cases {
		t.Run(name, func(t *testing.T) {
			ours, _, merged, orphans := conflictCase(t)
			if err := ResolveOrphans(merged, ours, orphans, ds); !errors.Is(err, ErrDecision) {
				t.Fatalf("%v", err)
			}
		})
	}
}

func TestKeepImpossibleWhenParentBecameText(t *testing.T) {
	ours := baseDoc()
	ours.Root.Children[2].Children = []*Node{nd("note", 40, OriginSecure)}
	theirs := baseDoc()
	theirs.Root.Children[2].Text = "texte"
	merged, orphans, err := MergePublic(baseDoc(), ours, theirs)
	if err != nil || len(orphans) != 1 || orphans[0].Reason != OrphanBecameText {
		t.Fatalf("%v %+v", err, orphans)
	}
	if err := ResolveOrphans(merged, ours, orphans, []Decision{{OrphanID: uid(40), Kind: DecideKeep}}); !errors.Is(err, ErrDecision) {
		t.Fatal(err)
	}
	ds := DefaultDecisions(orphans)
	if ds[0].Kind != DecideMove {
		t.Fatalf("%+v", ds)
	}
	if err := ResolveOrphans(merged, ours, orphans, ds); err != nil {
		t.Fatal(err)
	}
	if err := CheckSecureResult(merged, theirs); err != nil {
		t.Fatal(err)
	}
}

func TestSecureUserCannotTouchRetainedNodes(t *testing.T) {
	res, _, _ := resolve(t, Decision{OrphanID: uid(7), Kind: DecideKeep})
	for name, edit := range map[string]func(d *Document){
		"modifier":  func(d *Document) { d.Root.Children[0].Attrs = []Attr{{"sku", "Z"}} },
		"supprimer": func(d *Document) { d.Root.Children = d.Root.Children[1:] },
	} {
		t.Run(name, func(t *testing.T) {
			cur := clone(res)
			edit(cur)
			reverted, err := EnforceSecureRights(res, cur)
			if err != nil || len(reverted) == 0 {
				t.Fatalf("%v %+v", err, reverted)
			}
			if len(mustDiff(t, res, cur)) != 0 {
				t.Fatal("la modification d'un nœud conservé doit être annulée")
			}
		})
	}
	// un dossier secure ne peut pas forger un nœud conservé
	cur := clone(res)
	cur.Root.Children = append(cur.Root.Children, &Node{Name: "item", ID: uid(50), Origin: OriginPublic, Retained: true})
	if _, err := EnforceSecureRights(res, cur); !errors.Is(err, ErrInvalidModel) {
		t.Fatal(err)
	}
}

func TestManualResolution(t *testing.T) {
	ours, theirs, _, _ := conflictCase(t)
	// l'admin fournit : item 2 conservé avec la note 7, sans vault:* ; une note neuve.
	manual := clone(ours)
	manual.Root.Children[0].Children = manual.Root.Children[0].Children[1:] // retire name 3
	manual.Root.Children = append(manual.Root.Children, &Node{Name: "memo", Text: "arbitrage"})
	if err := PrepareManualResolution(manual, ours, theirs); err != nil {
		t.Fatal(err)
	}
	n := byID(manual)
	if !n[uid(2)].Retained || n[uid(4)].Retained {
		t.Fatal("seuls les nœuds supprimés dans public sont conservés")
	}
	memo := manual.Root.Children[len(manual.Root.Children)-1]
	if memo.Origin != OriginSecure || memo.ID == "" {
		t.Fatalf("%+v", memo)
	}
	if err := CheckSecureResult(manual, theirs); err != nil {
		t.Fatal(err)
	}

	// modifier un nœud public est refusé
	bad := clone(ours)
	bad.Root.Children[1].Children[0].Text = "falsifié"
	if err := PrepareManualResolution(bad, ours, theirs); err != nil {
		t.Fatal(err)
	}
	if err := CheckSecureResult(bad, theirs); !errors.Is(err, ErrDecision) {
		t.Fatal(err)
	}
	// forger une origine publique sur un nœud neuf est impossible
	forged := clone(theirs)
	forged.Root.Children = append(forged.Root.Children, &Node{Name: "forged", Origin: OriginPublic, Retained: true})
	if err := PrepareManualResolution(forged, ours, theirs); err != nil {
		t.Fatal(err)
	}
	if last := forged.Root.Children[len(forged.Root.Children)-1]; last.Origin != OriginSecure || last.Retained {
		t.Fatalf("%+v", last)
	}
}

func TestAdoptRetained(t *testing.T) {
	res, ours, _ := resolve(t, Decision{OrphanID: uid(7), Kind: DecideKeep})
	cur := clone(ours)
	if AdoptRetained(cur, res) != 1 {
		t.Fatal("item 2 doit être adopté")
	}
	if it := byID(cur)[uid(2)]; !it.Retained || !slices.Contains(it.Comments, RetainedComment) {
		t.Fatalf("%+v", it)
	}
	if AdoptRetained(cur, res) != 0 {
		t.Fatal("idempotent")
	}
}
