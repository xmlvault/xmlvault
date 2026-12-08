package domain

import "testing"

func TestNormalizeSeed(t *testing.T) {
	d := mustParse(t, `<catalog><item><name>x</name></item><item/></catalog>`)
	rep := Normalize(d, nil, nil, OriginPublic, counter(100))
	if rep.Assigned != 4 {
		t.Fatalf("%+v", rep)
	}
	var walk func(n *Node)
	ids := map[string]bool{}
	walk = func(n *Node) {
		if n.ID == "" || n.Origin != OriginPublic || ids[n.ID] {
			t.Errorf("nœud non normalisé: %+v", n)
		}
		ids[n.ID] = true
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(d.Root)
}

func TestNormalizeKeepsKnownAndRestoresOrigin(t *testing.T) {
	cur := clone(baseDoc())
	cur.Root.Children[0].Origin = OriginSecure // forgé
	cur.Root.Children[1].Origin = ""           // effacé
	cur.Root.Children[2].Retained = true       // forgé
	rep := Normalize(cur, nil, baseDoc(), OriginSecure, counter(100))
	if rep.Assigned != 0 || rep.Restored != 3 {
		t.Fatalf("%+v", rep)
	}
	if cs := mustDiff(t, baseDoc(), cur); len(cs) != 0 {
		t.Fatalf("%+v", cs)
	}
}

func TestNormalizeForgedAndDuplicateIDs(t *testing.T) {
	cur := clone(baseDoc())
	forged := &Node{Name: "forge", ID: uid(999), Origin: OriginPublic} // id inconnu
	dup := &Node{Name: "double", ID: uid(2), Origin: OriginPublic}     // id d'un nœud existant
	cur.Root.Children = append(cur.Root.Children, forged, dup)
	rep := Normalize(cur, nil, baseDoc(), OriginSecure, counter(100))
	if rep.Assigned != 2 {
		t.Fatalf("%+v", rep)
	}
	if forged.ID == uid(999) || forged.Origin != OriginSecure {
		t.Errorf("id forgé conservé: %+v", forged)
	}
	if dup.ID == uid(2) || dup.Origin != OriginSecure || cur.Root.Children[0].ID != uid(2) || cur.Root.Children[0].Origin != OriginPublic {
		t.Errorf("doublon mal traité: %+v / %+v", dup, cur.Root.Children[0])
	}
}

// Un nœud dont l'id est forgé mais dont la place correspond à un nœud connu
// libre est rattaché à ce nœud (et hérite de son origine : jamais d'élévation).
func TestNormalizeForgedIDRematchedGetsKnownOrigin(t *testing.T) {
	cur := clone(baseDoc())
	cur.Root.Children[0].ID = uid(999)
	cur.Root.Children[0].Origin = OriginSecure
	Normalize(cur, nil, baseDoc(), OriginSecure, counter(100))
	if got := cur.Root.Children[0]; got.Origin != OriginPublic {
		t.Fatalf("%+v", got)
	}
}

func TestNormalizeNewNodeGetsLevelOrigin(t *testing.T) {
	cur := clone(baseDoc())
	n := &Node{Name: "item", Origin: OriginPublic, Retained: true} // tente de s'attribuer public
	cur.Root.Children = append(cur.Root.Children, n)
	Normalize(cur, nil, baseDoc(), OriginSecure, counter(100))
	if n.ID == "" || n.Origin != OriginSecure || n.Retained {
		t.Fatalf("%+v", n)
	}
}

func TestNormalizePrevIDsStayStable(t *testing.T) {
	base := baseDoc()
	cur := clone(base)
	cur.Root.Children = append(cur.Root.Children, &Node{Name: "item"})
	Normalize(cur, nil, base, OriginSecure, counter(100))
	added := cur.Root.Children[3]
	// seconde ingestion : le fichier contient l'id attribué précédemment
	cur2 := clone(cur)
	rep := Normalize(cur2, cur, base, OriginSecure, counter(200))
	if rep.Assigned != 0 || cur2.Root.Children[3].ID != added.ID || cur2.Root.Children[3].Origin != OriginSecure {
		t.Fatalf("%+v %+v", rep, cur2.Root.Children[3])
	}
}

func TestNormalizeRematchesStrippedIDs(t *testing.T) {
	base := baseDoc()
	cur := clone(base)
	var strip func(n *Node)
	strip = func(n *Node) {
		n.ID, n.Origin = "", ""
		for _, c := range n.Children {
			strip(c)
		}
	}
	strip(cur.Root)
	cur.Root.Children[0].Children[0].Text = "x2" // en plus, une vraie modification
	rep := Normalize(cur, nil, base, OriginPublic, counter(100))
	if rep.Assigned != 0 || rep.Rematched != 6 {
		t.Fatalf("tous les nœuds doivent être retrouvés (name 3 par position): %+v", rep)
	}
	cs := mustDiff(t, base, cur)
	if len(cs) != 1 || cs[0].Kind != Modified || cs[0].ID != uid(3) {
		t.Fatalf("%+v", cs)
	}
}

func TestNormalizeRematchExactAndPositional(t *testing.T) {
	base := baseDoc()
	cur := clone(base)
	for _, it := range cur.Root.Children {
		it.ID, it.Origin = "", ""
	}
	cur.Root.Children[0], cur.Root.Children[1] = cur.Root.Children[1], cur.Root.Children[0] // 4, 2, 6
	Normalize(cur, nil, base, OriginPublic, counter(100))
	got := []string{cur.Root.Children[0].ID, cur.Root.Children[1].ID, cur.Root.Children[2].ID}
	if got[0] != uid(4) || got[1] != uid(2) || got[2] != uid(6) {
		t.Fatalf("appariement exact attendu: %v", got)
	}
}

func TestNormalizeAmbiguousStaysNew(t *testing.T) {
	base := baseDoc() // 3 items, tous différents
	cur := clone(base)
	cur.Root.Children = cur.Root.Children[:2] // 2 items sans id et modifiés
	for _, it := range cur.Root.Children {
		it.ID, it.Origin = "", ""
		attr(it, "z", "1")
	}
	rep := Normalize(cur, nil, base, OriginPublic, counter(100))
	// 3 réf non appariées vs 2 courants : pas d'appariement positionnel
	if rep.Rematched != 0 || rep.Assigned < 2 {
		t.Fatalf("%+v", rep)
	}
}

func TestNormalizeRootRenamed(t *testing.T) {
	cur := clone(baseDoc())
	cur.Root.ID, cur.Root.Name = "", "autre"
	Normalize(cur, nil, baseDoc(), OriginPublic, counter(100))
	if cur.Root.ID == uid(1) || cur.Root.ID == "" {
		t.Fatalf("%+v", cur.Root)
	}
}
