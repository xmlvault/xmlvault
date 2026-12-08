package domain

import (
	"math/rand"
	"testing"
)

func bigBase() *Document {
	// catalog(1) avec 4 items publics ; certains ont des enfants publics et des nœuds secure.
	id := 1
	next := func() int { id++; return id }
	leaf := func(name string, o Origin, text string) *Node {
		return txt(nd(name, next(), o), text)
	}
	root := nd("catalog", 1, OriginPublic)
	for i := 0; i < 4; i++ {
		it := nd("item", next(), OriginPublic,
			leaf("a", OriginPublic, "a"), leaf("b", OriginPublic, "b"))
		if i%2 == 0 {
			it.Children = append(it.Children, nd("sec", next(), OriginSecure, leaf("deep", OriginSecure, "d")))
		}
		root.Children = append(root.Children, it)
	}
	root.Children = append(root.Children, nd("top-secure", next(), OriginSecure))
	return doc(root)
}

func allNodes(n *Node, parent *Node, out *[][2]*Node) {
	*out = append(*out, [2]*Node{n, parent})
	for _, c := range n.Children {
		allNodes(c, n, out)
	}
}

func contains(root, x *Node) bool {
	if root == x {
		return true
	}
	for _, c := range root.Children {
		if contains(c, x) {
			return true
		}
	}
	return false
}

func mutate(r *rand.Rand, d *Document, nextID *int) {
	var nodes [][2]*Node
	allNodes(d.Root, nil, &nodes)
	pick := func() [2]*Node { return nodes[r.Intn(len(nodes))] }
	switch r.Intn(7) {
	case 0: // suppression
		p := pick()
		if p[1] != nil {
			removeChild(p[1], p[0])
		}
	case 1: // déplacement
		p, dst := pick(), pick()
		if p[1] != nil && dst[0].Text == "" && !contains(p[0], dst[0]) {
			removeChild(p[1], p[0])
			dst[0].Children = append(dst[0].Children, p[0])
		}
	case 2: // texte
		p := pick()
		if len(p[0].Children) == 0 {
			p[0].Text = "t" + string(rune('a'+r.Intn(20)))
		}
	case 3: // attribut
		p := pick()
		p[0].Attrs = []Attr{{"k", string(rune('a' + r.Intn(5)))}}
	case 4: // ajout (normalisation donnera origin secure)
		p := pick()
		if p[0].Text == "" {
			*nextID++
			p[0].Children = append(p[0].Children, &Node{Name: "new"})
		}
	case 5: // réordonnancement
		p := pick()
		r.Shuffle(len(p[0].Children), func(i, j int) { p[0].Children[i], p[0].Children[j] = p[0].Children[j], p[0].Children[i] })
	case 6: // forge d'origine
		p := pick()
		p[0].Origin = OriginSecure
	}
}

func TestRightsRandomized(t *testing.T) {
	r := rand.New(rand.NewSource(42))
	base := bigBase()
	for iter := 0; iter < 3000; iter++ {
		cur := clone(base)
		nextID := 0
		for k, n := 0, 1+r.Intn(6); k < n; k++ {
			mutate(r, cur, &nextID)
		}
		Normalize(cur, nil, base, OriginSecure, counter(1000+iter*100))
		rev, err := EnforceSecureRights(base, cur)
		if err != nil {
			t.Fatalf("iter %d: %v", iter, err)
		}
		cs, err := Diff(base, cur)
		if err != nil {
			t.Fatalf("iter %d: %v", iter, err)
		}
		view, err := newRightsView(base, cur)
		if err != nil {
			t.Fatal(err)
		}
		if v := view.violations(cs); len(v) > 0 {
			t.Fatalf("iter %d: changement public subsistant %+v (annulés: %d)", iter, v[0], len(rev))
		}
		for _, c := range cs {
			if c.Kind == Added && c.New.Origin != OriginSecure {
				t.Fatalf("iter %d: ajout non secure %+v", iter, c)
			}
		}
		if _, err := Marshal(cur); err != nil {
			t.Fatalf("iter %d: %v", iter, err)
		}
		// idempotence
		if rev2, err := EnforceSecureRights(base, cur); err != nil || len(rev2) != 0 {
			t.Fatalf("iter %d: second passage: %v %v", iter, err, rev2)
		}
	}
}
