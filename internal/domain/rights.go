package domain

import (
	"fmt"
	"slices"
)

func cloneOwn(n *Node) *Node {
	c := *n
	c.Attrs = append([]Attr(nil), n.Attrs...)
	c.Refs = append([]Ref(nil), n.Refs...)
	c.Comments = append([]string(nil), n.Comments...)
	c.Children = nil
	return &c
}

func cloneTree(n *Node) *Node {
	c := cloneOwn(n)
	for _, ch := range n.Children {
		c.Children = append(c.Children, cloneTree(ch))
	}
	return c
}

func copyOwn(dst, src *Node) {
	dst.Name, dst.ID, dst.Origin, dst.Retained, dst.Text = src.Name, src.ID, src.Origin, src.Retained, src.Text
	dst.Attrs = append([]Attr(nil), src.Attrs...)
	dst.Refs = append([]Ref(nil), src.Refs...)
	dst.Comments = append([]string(nil), src.Comments...)
}

// cloneMissing copie n et ses descendants absents de have ; un nœud déjà
// présent ailleurs dans le document courant n'est pas dupliqué.
func cloneMissing(n *Node, have map[string]*Node) *Node {
	c := cloneOwn(n)
	have[c.ID] = c
	for _, ch := range n.Children {
		if _, ok := have[ch.ID]; ok {
			continue
		}
		c.Children = append(c.Children, cloneMissing(ch, have))
	}
	return c
}

// rightsView calcule ce qui est interdit à un utilisateur secure. Un nœud
// public ne peut être ni modifié, ni supprimé, ni déplacé ; « déplacé » veut
// dire : autre parent, ou ordre modifié par rapport aux autres nœuds publics
// (glisser un nœud secure entre deux nœuds publics ne déplace pas ces derniers).
type rightsView struct {
	base, cur  map[string]*entry
	pubReorder map[string]bool
}

func newRightsView(base, cur *Document) (*rightsView, error) {
	bi, _, err := indexDoc(base)
	if err != nil {
		return nil, err
	}
	ci, corder, err := indexDoc(cur)
	if err != nil {
		return nil, err
	}
	pub := func(e *entry) bool { return e.n.Origin == OriginPublic }
	return &rightsView{base: bi, cur: ci, pubReorder: reorderedIDs(bi, corder, pub)}, nil
}

// violations retourne les changements interdits. La liste de Diff ne suffit
// pas : Diff désigne le nœud « déplacé » en tenant compte aussi des nœuds
// secure, ce qui peut désigner un autre nœud public que celui dont l'ordre
// relatif a réellement changé. Les déplacements publics sont donc complétés
// ici à partir de l'ordre entre nœuds publics seulement.
func (v *rightsView) violations(changes []Change) []Change {
	var out []Change
	moved := map[string]bool{}
	for _, c := range changes {
		if v.forbidden(c) {
			out = append(out, c)
			if c.Kind == Moved {
				moved[c.ID] = true
			}
		}
	}
	ids := make([]string, 0, len(v.pubReorder))
	for id := range v.pubReorder {
		if !moved[id] {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		b, e := v.base[id], v.cur[id]
		out = append(out, Change{Kind: Moved, ID: id, ParentID: e.parentID(), Path: e.path, Origin: OriginPublic, Old: b.n, New: e.n})
	}
	return out
}

func (v *rightsView) forbidden(c Change) bool {
	if c.Origin != OriginPublic {
		return false
	}
	switch c.Kind {
	case Removed, Modified:
		return true
	case Moved:
		return v.base[c.ID].parentID() != c.ParentID || v.pubReorder[c.ID]
	}
	return false
}

// FilterSecureView retire d'une liste de changements ceux qui concernent un
// nœud public sans être un vrai changement (déplacement apparent dû au seul
// déplacement d'un nœud secure). À appliquer après EnforceSecureRights.
func FilterSecureView(cs []Change) []Change {
	out := make([]Change, 0, len(cs))
	for _, c := range cs {
		if c.Origin == OriginPublic && c.Kind == Moved {
			continue
		}
		out = append(out, c)
	}
	return out
}

// EnforceSecureRights applique la règle du dossier secure : aucune
// modification, suppression ni déplacement d'un nœud origin="public". cur
// (déjà normalisé) est corrigé sur place ; les changements annulés sont
// retournés. Les ajouts et modifications de nœuds secure sont conservés.
//
// Un nœud public supprimé est rétabli avec son sous-arbre complet (y compris
// les nœuds secure qu'il contenait), à sa position d'origine parmi ses frères
// publics.
func EnforceSecureRights(base, cur *Document) ([]Change, error) {
	return enforceSecureRights(base, cur, false)
}

// enforceSecureRights : voir EnforceSecureRights. allowRetained tolère dans
// cur des nœuds publics conservés (vault:retained) absents de base : réservé
// à la fusion, où base est la version publique. Un dossier secure ne peut
// jamais en créer (Normalize ne laisse pas forger vault:retained).
func enforceSecureRights(base, cur *Document, allowRetained bool) ([]Change, error) {
	changes, err := Diff(base, cur)
	if err != nil {
		return nil, err
	}
	view, err := newRightsView(base, cur)
	if err != nil {
		return nil, err
	}
	for _, c := range changes {
		if c.Kind == Added && c.New.Origin == OriginPublic && !(allowRetained && c.New.Retained) {
			return nil, fmt.Errorf("%w: ajout d'un nœud public dans secure (%s)", ErrInvalidModel, c.Path)
		}
	}
	reverted := view.violations(changes)
	if len(reverted) == 0 {
		return nil, nil
	}

	if cur.Root.ID != base.Root.ID {
		cur.Root = cloneTree(base.Root)
		return changes, nil
	}

	cIdx := map[string]*Node{}
	cParent := map[*Node]*Node{}
	var index func(n, p *Node)
	index = func(n, p *Node) {
		cIdx[n.ID] = n
		cParent[n] = p
		for _, c := range n.Children {
			index(c, n)
		}
	}
	index(cur.Root, nil)

	// Pour chaque parent public de la base : ses enfants publics, dans l'ordre de la base.
	wanted := map[string][]*Node{} // id du parent → enfants publics (nœuds courants)
	var parentOrder []string
	var publicNodes []*Node

	var walk func(b, bp *Node)
	walk = func(b, bp *Node) {
		if b.Origin == OriginPublic {
			c := cIdx[b.ID]
			if c == nil {
				c = cloneOwn(b)
				cIdx[b.ID] = c
				for _, bc := range b.Children {
					if bc.Origin == OriginSecure && cIdx[bc.ID] == nil {
						sub := cloneMissing(bc, cIdx)
						c.Children = append(c.Children, sub)
						cParent[sub] = c
					}
				}
			} else {
				copyOwn(c, b)
			}
			publicNodes = append(publicNodes, c)
			if bp != nil {
				pc := cIdx[bp.ID]
				if old := cParent[c]; old != pc {
					if old != nil {
						removeChild(old, c)
					}
					cParent[c] = pc
				}
				if _, ok := wanted[bp.ID]; !ok {
					parentOrder = append(parentOrder, bp.ID)
				}
				wanted[bp.ID] = append(wanted[bp.ID], c)
			}
		}
		for _, bc := range b.Children {
			walk(bc, b)
		}
	}
	walk(base.Root, nil)

	for _, pid := range parentOrder {
		placePublic(cIdx[pid], wanted[pid])
	}

	// Un nœud texte ne peut pas avoir d'enfants : on retire ce qui a été ajouté dessous.
	for _, p := range publicNodes {
		if p.Text == "" || len(p.Children) == 0 {
			continue
		}
		kept := p.Children[:0:0]
		for _, c := range p.Children {
			if c.Origin == OriginPublic {
				kept = append(kept, c)
				continue
			}
			reverted = append(reverted, Change{Kind: Added, ID: c.ID, ParentID: p.ID, Origin: c.Origin, Root: true, New: c})
		}
		p.Children = kept
	}

	after, err := Diff(base, cur)
	if err != nil {
		return nil, err
	}
	view, err = newRightsView(base, cur)
	if err != nil {
		return nil, err
	}
	if v := view.violations(after); len(v) > 0 {
		return nil, fmt.Errorf("%w: annulation incomplète (%s %s)", ErrInvalidModel, v[0].Kind, v[0].Path)
	}
	return reverted, nil
}

func removeChild(p, c *Node) {
	for i, ch := range p.Children {
		if ch == c {
			p.Children = append(p.Children[:i:i], p.Children[i+1:]...)
			return
		}
	}
}

// placePublic remet les enfants publics B (ordre de la base) dans P : l'ordre
// relatif des enfants non publics est conservé, chaque nœud public reste au
// plus près de son emplacement courant, et les nœuds rétablis suivent leur
// frère public précédent.
func placePublic(p *Node, b []*Node) {
	inB := map[*Node]bool{}
	for _, n := range b {
		inB[n] = true
	}
	var rest []*Node
	gaps := map[*Node]int{}
	for _, ch := range p.Children {
		if inB[ch] {
			gaps[ch] = len(rest)
		} else {
			rest = append(rest, ch)
		}
	}
	gapList := make([]int, len(b))
	prev := 0
	for i, n := range b {
		g, ok := gaps[n]
		if !ok || g < prev {
			g = prev
		}
		gapList[i], prev = g, g
	}
	out := make([]*Node, 0, len(rest)+len(b))
	bi := 0
	for i := 0; i <= len(rest); i++ {
		for bi < len(b) && gapList[bi] == i {
			out = append(out, b[bi])
			bi++
		}
		if i < len(rest) {
			out = append(out, rest[i])
		}
	}
	p.Children = out
}
