package domain

import (
	"fmt"
	"slices"
	"sort"
)

// ChangeKind qualifie un changement de nœud.
type ChangeKind string

const (
	Added    ChangeKind = "added"
	Removed  ChangeKind = "removed"
	Modified ChangeKind = "modified" // contenu propre : nom, attributs, références, texte, commentaires, vault:retained
	Moved    ChangeKind = "moved"    // autre parent, ou ordre relatif modifié
)

// Change décrit un changement pour un nœud, identifié par vault:id.
// Added et Removed sont rapportés pour chaque nœud du sous-arbre ; Root vaut
// true pour la racine du sous-arbre ajouté/supprimé (utile à l'affichage).
type Change struct {
	Kind     ChangeKind
	ID       string
	ParentID string // parent dans le document courant (ancien parent si Removed)
	Path     string // chemin lisible, ex. /catalog/item[2]/name
	Origin   Origin // origine du nœud dans la base (ou courante si Added)
	Root     bool
	Old, New *Node // pointeurs dans les documents ; ne pas s'en servir pour les enfants
}

type entry struct {
	n      *Node
	parent *entry
	idx    int
	path   string
}

func (e *entry) parentID() string {
	if e.parent == nil {
		return ""
	}
	return e.parent.n.ID
}

// indexDoc indexe les nœuds par id et exige des ids présents et uniques.
func indexDoc(d *Document) (map[string]*entry, []*entry, error) {
	if d == nil || d.Root == nil {
		return nil, nil, fmt.Errorf("%w: document sans racine", ErrInvalidModel)
	}
	idx := map[string]*entry{}
	var order []*entry
	var walk func(n *Node, parent *entry, i int, path string) error
	walk = func(n *Node, parent *entry, i int, path string) error {
		if n.ID == "" || !isUUID(n.ID) {
			return fmt.Errorf("%w: nœud %q sans vault:id valide", ErrInvalidModel, path)
		}
		if _, dup := idx[n.ID]; dup {
			return fmt.Errorf("%w: vault:id dupliqué %s", ErrInvalidModel, n.ID)
		}
		e := &entry{n: n, parent: parent, idx: i, path: path}
		idx[n.ID] = e
		order = append(order, e)
		count := map[string]int{}
		for j, c := range n.Children {
			count[c.Name]++
			if err := walk(c, e, j, fmt.Sprintf("%s/%s[%d]", path, c.Name, count[c.Name])); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(d.Root, nil, 0, "/"+d.Root.Name); err != nil {
		return nil, nil, err
	}
	return idx, order, nil
}

func sameOwn(a, b *Node) bool {
	return a.Name == b.Name && a.Origin == b.Origin && a.Retained == b.Retained && a.Text == b.Text &&
		slices.Equal(a.Attrs, b.Attrs) && slices.Equal(a.Refs, b.Refs) && slices.Equal(a.Comments, b.Comments)
}

// Diff compare deux documents normalisés (tous les nœuds ont un vault:id).
// L'ordre du résultat est déterministe : nœuds du document courant en ordre
// de document, puis suppressions en ordre du document de base.
func Diff(base, cur *Document) ([]Change, error) {
	bi, border, err := indexDoc(base)
	if err != nil {
		return nil, err
	}
	ci, corder, err := indexDoc(cur)
	if err != nil {
		return nil, err
	}
	reordered := reorderedIDs(bi, corder, nil)

	var out []Change
	for _, e := range corder {
		id := e.n.ID
		b, ok := bi[id]
		if !ok {
			_, parentKnown := bi[e.parentID()]
			out = append(out, Change{Kind: Added, ID: id, ParentID: e.parentID(), Path: e.path,
				Origin: e.n.Origin, Root: e.parent == nil || parentKnown, New: e.n})
			continue
		}
		if !sameOwn(b.n, e.n) {
			out = append(out, Change{Kind: Modified, ID: id, ParentID: e.parentID(), Path: e.path, Origin: b.n.Origin, Old: b.n, New: e.n})
		}
		if b.parentID() != e.parentID() || reordered[id] {
			out = append(out, Change{Kind: Moved, ID: id, ParentID: e.parentID(), Path: e.path, Origin: b.n.Origin, Old: b.n, New: e.n})
		}
	}
	for _, b := range border {
		if _, ok := ci[b.n.ID]; ok {
			continue
		}
		_, parentKept := ci[b.parentID()]
		out = append(out, Change{Kind: Removed, ID: b.n.ID, ParentID: b.parentID(), Path: b.path,
			Origin: b.n.Origin, Root: b.parent == nil || parentKept, Old: b.n})
	}
	return out, nil
}

// reorderedIDs retourne les nœuds dont la position relative a changé parmi
// leurs frères déjà présents sous le même parent dans la base : tout nœud hors
// de la plus longue sous-suite croissante des positions d'origine.
//
// only, s'il est fourni, restreint la comparaison aux frères qu'il accepte
// (les nœuds publics, pour les droits : l'ordre relatif d'un nœud secure ne
// compte pas).
func reorderedIDs(bi map[string]*entry, corder []*entry, only func(*entry) bool) map[string]bool {
	res := map[string]bool{}
	for _, p := range corder {
		var ids []string
		var pos []int
		for _, c := range p.n.Children {
			if b, ok := bi[c.ID]; ok && b.parentID() == p.n.ID && (only == nil || only(b)) {
				ids = append(ids, c.ID)
				pos = append(pos, b.idx)
			}
		}
		if len(ids) < 2 {
			continue
		}
		keep := lis(pos)
		for i, id := range ids {
			if !keep[i] {
				res[id] = true
			}
		}
	}
	return res
}

// lis retourne les indices d'une plus longue sous-suite strictement croissante.
func lis(a []int) map[int]bool {
	tails := []int{} // indices dans a
	prev := make([]int, len(a))
	for i, v := range a {
		j := sort.Search(len(tails), func(k int) bool { return a[tails[k]] >= v })
		if j > 0 {
			prev[i] = tails[j-1]
		} else {
			prev[i] = -1
		}
		if j == len(tails) {
			tails = append(tails, i)
		} else {
			tails[j] = i
		}
	}
	keep := map[int]bool{}
	if len(tails) == 0 {
		return keep
	}
	for i := tails[len(tails)-1]; i >= 0; i = prev[i] {
		keep[i] = true
	}
	return keep
}
