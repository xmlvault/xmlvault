package domain

import (
	"fmt"
	"strings"
)

// RestoreSecure calcule le document d'un dossier secure après restauration de
// la version target : les nœuds origin="secure" reviennent à leur état de
// target, les nœuds publics restent tels qu'ils sont dans head (le sommet
// actuel de la branche). Les nœuds secure de target qui ne peuvent pas être
// rétablis (leur parent public n'existe plus dans head, ou ils se trouvent
// sous un nœud absent de target) sont retournés dans skipped.
//
// Invariant : Diff(head, résultat) ne contient aucun changement sur un nœud
// public, et tout nœud secure du résultat existe dans target.
func RestoreSecure(target, head *Document) (res *Document, skipped []Change, err error) {
	hi, _, err := indexDoc(head)
	if err != nil {
		return nil, nil, err
	}
	ti, _, err := indexDoc(target)
	if err != nil {
		return nil, nil, err
	}
	if target.Root.ID != head.Root.ID {
		return nil, nil, fmt.Errorf("%w: racines différentes", ErrInvalidModel)
	}

	skip := func(n *Node) {
		e := ti[n.ID]
		skipped = append(skipped, Change{Kind: Removed, ID: n.ID, ParentID: e.parentID(), Path: e.path, Origin: OriginSecure, Root: true, Old: n})
	}
	var skipSecure func(n *Node)
	skipSecure = func(n *Node) {
		if n.Origin == OriginSecure {
			skip(n)
		}
		for _, c := range n.Children {
			skipSecure(c)
		}
	}

	// 1. Départ : target, sans les nœuds publics qui n'existent plus dans head.
	cur := cloneTree(target.Root)
	var prune func(n *Node)
	prune = func(n *Node) {
		kept := n.Children[:0:0]
		for _, c := range n.Children {
			if c.Origin == OriginPublic {
				if _, ok := hi[c.ID]; !ok {
					skipSecure(c)
					continue
				}
			}
			kept = append(kept, c)
			prune(c)
		}
		n.Children = kept
	}
	prune(cur)

	// 2. Squelette public de head, nœuds secure de target.
	out := &Document{Root: cur}
	if _, err := EnforceSecureRights(head, out); err != nil {
		return nil, nil, err
	}

	// 3. Les nœuds secure absents de target (venus du rétablissement d'un
	// sous-arbre public de head) n'existaient pas à cette version : on les retire.
	var strip func(n *Node)
	strip = func(n *Node) {
		kept := n.Children[:0:0]
		for _, c := range n.Children {
			if c.Origin == OriginSecure {
				if _, ok := ti[c.ID]; !ok {
					var lost func(x *Node)
					lost = func(x *Node) {
						if _, ok := ti[x.ID]; ok && x.Origin == OriginSecure {
							skip(ti[x.ID].n)
						}
						for _, y := range x.Children {
							lost(y)
						}
					}
					lost(c)
					continue
				}
			}
			kept = append(kept, c)
			strip(c)
		}
		n.Children = kept
	}
	strip(out.Root)

	// 4. Un nœud secure non rétablissable mais toujours présent dans head n'est
	// pas détruit : il garde sa place de head.
	have := map[string]*Node{}
	collect(out.Root, have)
	for _, s := range append([]Change(nil), skipped...) {
		h, ok := hi[s.ID]
		if !ok || have[s.ID] != nil {
			continue
		}
		if parent := have[h.parentID()]; parent != nil && parent.Text == "" {
			parent.Children = append(parent.Children, cloneMissing(h.n, have))
		}
	}
	return out, dedupe(skipped), nil
}

func dedupe(cs []Change) []Change {
	seen := map[string]bool{}
	var out []Change
	for _, c := range cs {
		if !seen[c.ID] {
			seen[c.ID] = true
			out = append(out, c)
		}
	}
	return out
}

// Summarize décrit des changements par compteurs, sans aucun contenu : sert
// aux messages de commit générés.
func Summarize(cs []Change) string {
	var added, removed, modified, moved int
	for _, c := range cs {
		switch c.Kind {
		case Added:
			if c.Root {
				added++
			}
		case Removed:
			if c.Root {
				removed++
			}
		case Modified:
			modified++
		case Moved:
			moved++
		}
	}
	var parts []string
	for _, p := range []struct {
		n     int
		label string
	}{{added, "ajout(s)"}, {modified, "modification(s)"}, {removed, "suppression(s)"}, {moved, "déplacement(s)"}} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", p.n, p.label))
		}
	}
	if len(parts) == 0 {
		return "aucun changement"
	}
	return strings.Join(parts, ", ")
}
