package domain

import (
	"fmt"
	"testing"
)

// uid fabrique un UUID de test lisible : uid(7) = 00000000-0000-0000-0000-000000000007.
func uid(n int) string { return fmt.Sprintf("00000000-0000-0000-0000-%012d", n) }

// nd construit un nœud normalisé.
func nd(name string, id int, o Origin, kids ...*Node) *Node {
	n := &Node{Name: name, ID: uid(id), Origin: o}
	n.Children = kids
	return n
}

func txt(n *Node, s string) *Node { n.Text = s; return n }

func attr(n *Node, k, v string) *Node {
	n.Attrs = append(n.Attrs, Attr{k, v})
	return n
}

func doc(root *Node) *Document { return &Document{Root: root} }

// counter retourne un générateur d'ids déterministe à partir de start.
func counter(start int) func() string {
	n := start
	return func() string { n++; return uid(n) }
}

// base standard :
//
//	catalog(1) ─ item(2){sku=A} ─ name(3)"x"
//	           ├ item(4){sku=B} ─ name(5)"y"
//	           └ item(6){sku=C}
func baseDoc() *Document {
	return doc(nd("catalog", 1, OriginPublic,
		nd("item", 2, OriginPublic, txt(nd("name", 3, OriginPublic), "x")),
		nd("item", 4, OriginPublic, txt(nd("name", 5, OriginPublic), "y")),
		nd("item", 6, OriginPublic),
	))
}

func clone(d *Document) *Document { return &Document{Root: cloneTree(d.Root)} }

func kinds(cs []Change) map[string][]ChangeKind {
	m := map[string][]ChangeKind{}
	for _, c := range cs {
		m[c.ID] = append(m[c.ID], c.Kind)
	}
	return m
}

func mustDiff(t *testing.T, a, b *Document) []Change {
	t.Helper()
	cs, err := Diff(a, b)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	return cs
}
