package domain

import (
	"errors"
	"testing"
)

func TestNewUUID(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		u := NewUUID()
		if !isUUID(u) || seen[u] {
			t.Fatalf("UUID invalide ou dupliqué: %q", u)
		}
		seen[u] = true
	}
}

func TestDiffIdentical(t *testing.T) {
	if cs := mustDiff(t, baseDoc(), baseDoc()); len(cs) != 0 {
		t.Fatalf("changements inattendus: %+v", cs)
	}
}

func TestDiffModified(t *testing.T) {
	cases := map[string]func(*Document){
		"texte":       func(d *Document) { d.Root.Children[0].Children[0].Text = "z" },
		"attribut":    func(d *Document) { attr(d.Root.Children[0], "sku", "A") },
		"commentaire": func(d *Document) { d.Root.Children[1].Comments = []string{"c"} },
		"retained":    func(d *Document) { d.Root.Children[2].Retained = true },
		"nom":         func(d *Document) { d.Root.Children[2].Name = "autre" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cur := clone(baseDoc())
			mutate(cur)
			cs := mustDiff(t, baseDoc(), cur)
			if len(cs) != 1 || cs[0].Kind != Modified {
				t.Fatalf("%+v", cs)
			}
		})
	}
}

func TestDiffAddedAndRemoved(t *testing.T) {
	cur := clone(baseDoc())
	cur.Root.Children = append(cur.Root.Children, nd("item", 7, OriginSecure, nd("name", 8, OriginSecure)))
	cur.Root.Children = append(cur.Root.Children[:1], cur.Root.Children[2:]...) // retire item 4 (et name 5)
	cs := mustDiff(t, baseDoc(), cur)
	k := kinds(cs)
	for _, id := range []int{7, 8} {
		if len(k[uid(id)]) != 1 || k[uid(id)][0] != Added {
			t.Errorf("%d: %v", id, k[uid(id)])
		}
	}
	for _, id := range []int{4, 5} {
		if len(k[uid(id)]) != 1 || k[uid(id)][0] != Removed {
			t.Errorf("%d: %v", id, k[uid(id)])
		}
	}
	for _, c := range cs {
		wantRoot := c.ID == uid(7) || c.ID == uid(4)
		if c.Root != wantRoot {
			t.Errorf("%s Root=%v", c.ID, c.Root)
		}
		if c.ID == uid(7) && (c.Path != "/catalog/item[3]" || c.ParentID != uid(1)) {
			t.Errorf("chemin/parent: %+v", c)
		}
	}
}

func TestDiffMovedParent(t *testing.T) {
	cur := clone(baseDoc())
	n := cur.Root.Children[1].Children[0] // name 5
	cur.Root.Children[1].Children = nil
	cur.Root.Children[2].Children = []*Node{n}
	cs := mustDiff(t, baseDoc(), cur)
	if len(cs) != 1 || cs[0].Kind != Moved || cs[0].ID != uid(5) {
		t.Fatalf("%+v", cs)
	}
}

func TestDiffReorder(t *testing.T) {
	cur := clone(baseDoc())
	c := cur.Root.Children
	c[0], c[2] = c[2], c[0] // 6,4,2
	cs := mustDiff(t, baseDoc(), cur)
	moved := 0
	for _, c := range cs {
		if c.Kind != Moved {
			t.Fatalf("%+v", c)
		}
		moved++
	}
	if moved == 0 || moved > 2 {
		t.Fatalf("%d déplacements", moved)
	}
}

func TestDiffInsertionIsNotMove(t *testing.T) {
	cur := clone(baseDoc())
	cur.Root.Children = append([]*Node{nd("item", 9, OriginSecure)}, cur.Root.Children...)
	cs := mustDiff(t, baseDoc(), cur)
	if len(cs) != 1 || cs[0].Kind != Added {
		t.Fatalf("%+v", cs)
	}
}

func TestDiffRequiresValidIDs(t *testing.T) {
	noID := clone(baseDoc())
	noID.Root.Children[0].ID = ""
	dup := clone(baseDoc())
	dup.Root.Children[1].ID = uid(2)
	for name, d := range map[string]*Document{"sans id": noID, "dupliqué": dup} {
		if _, err := Diff(baseDoc(), d); !errors.Is(err, ErrInvalidModel) {
			t.Errorf("%s (cur): %v", name, err)
		}
		if _, err := Diff(d, baseDoc()); !errors.Is(err, ErrInvalidModel) {
			t.Errorf("%s (base): %v", name, err)
		}
	}
}
