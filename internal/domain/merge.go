package domain

import (
	"fmt"
	"slices"
)

// OrphanReason explique pourquoi un nœud secure ne peut plus être rattaché.
type OrphanReason string

const (
	OrphanAncestorDeleted OrphanReason = "ancestor_deleted"  // un ancêtre public a été supprimé dans public
	OrphanBecameText      OrphanReason = "became_text"       // son parent public est devenu un nœud texte
	OrphanRootReplaced    OrphanReason = "root_replaced"     // la racine publique a été remplacée
	OrphanRefDeleted      OrphanReason = "reference_deleted" // il référence (vault:refs) un nœud qui a disparu
)

// Orphan est un sous-arbre secure (Node est sa racine, détachée de son
// parent) qui n'a plus d'endroit où vivre après l'application de public.
type Orphan struct {
	Node       *Node
	Path       string // chemin dans le document « ours »
	ParentID   string // parent dans « ours »
	AncestorID string // nœud à l'origine de l'orphelinat (ancêtre public supprimé ou devenu texte, nœud référencé disparu)
	Reason     OrphanReason
	// Refs : nœuds référencés depuis le sous-arbre orphelin, hors de lui, et
	// absents du résultat de la fusion (triés). Les conserver (DecideKeep)
	// rétablit ceux qui sont publics.
	Refs []string
}

// PublicView retourne une copie du document sans aucun nœud secure ni nœud
// conservé (vault:retained, supprimé dans public), ni leurs descendants :
// c'est le squelette public attendu.
func PublicView(d *Document) *Document {
	var cp func(n *Node) *Node
	cp = func(n *Node) *Node {
		c := cloneOwn(n)
		for _, ch := range n.Children {
			if ch.Origin != OriginSecure && !ch.Retained {
				c.Children = append(c.Children, cp(ch))
			}
		}
		return c
	}
	return &Document{Root: cp(d.Root)}
}

// MergePublic fusionne la version publique theirs dans le document secure
// ours. base est le dernier état commun (nil : pas de contrôle).
//
// Comme le dossier secure ne peut jamais modifier un nœud public, le merge
// 3-way par nœud se ramène à : le squelette public vient de theirs, les nœuds
// secure viennent de ours, et un nœud secure dont l'ancêtre public a disparu
// (ou est devenu un nœud texte) est orphelin. base sert à vérifier que
// secure n'a effectivement touché à aucun nœud public ; sinon ErrInvalidModel.
//
// Le résultat ne contient pas les orphelins. L'appelant choisit : ouvrir un
// conflit (orchestrateur), ou les rattacher (ReattachOrphans, rebase d'un
// fichier local). theirs ne doit contenir que des nœuds publics.
//
// Nœuds conservés : un nœud public de ours marqué vault:retained (supprimé
// dans public, gardé par arbitrage admin) n'appartient plus au squelette
// public ; absent de theirs, il est conservé tel quel avec son sous-arbre.
// S'il réapparaît dans theirs (restauration côté public), il redevient un
// nœud public ordinaire et reprend le contenu de theirs.
func MergePublic(base, ours, theirs *Document) (*Document, []Orphan, error) {
	oi, _, err := indexDoc(ours)
	if err != nil {
		return nil, nil, err
	}
	ti, _, err := indexDoc(theirs)
	if err != nil {
		return nil, nil, err
	}
	for id, e := range ti {
		if e.n.Origin != OriginPublic || e.n.Retained {
			return nil, nil, fmt.Errorf("%w: la version publique contient un nœud %q d'origine %q", ErrInvalidModel, e.path, e.n.Origin)
		}
		// Identité dérivée du fichier (draw.io) : public a créé un nœud dont
		// l'identifiant est déjà pris par un nœud secure. Rien n'est écrasé.
		if o := oi[id]; o != nil && o.n.Origin == OriginSecure {
			return nil, nil, fmt.Errorf("%w: identifiant %s déjà utilisé par un nœud secure", ErrInvalidModel, id)
		}
	}
	if base != nil {
		changes, err := Diff(base, ours)
		if err != nil {
			return nil, nil, err
		}
		view, err := newRightsView(base, ours)
		if err != nil {
			return nil, nil, err
		}
		for _, c := range changes {
			if view.forbidden(c) {
				return nil, nil, fmt.Errorf("%w: secure a modifié un nœud public (%s %s)", ErrInvalidModel, c.Kind, c.Path)
			}
		}
	}

	var orphans []Orphan
	// collect enregistre les sous-arbres secure situés sous le nœud public
	// supprimé n (ils sont détachés de l'arbre fusionné).
	var collect func(n *Node, ancestor string, reason OrphanReason)
	collect = func(n *Node, ancestor string, reason OrphanReason) {
		for _, c := range n.Children {
			if c.Origin == OriginSecure {
				e := oi[c.ID]
				orphans = append(orphans, Orphan{Node: c, Path: e.path, ParentID: e.parentID(), AncestorID: ancestor, Reason: reason})
			} else {
				collect(c, ancestor, reason)
			}
		}
	}

	if ours.Root.ID != theirs.Root.ID {
		collect(cloneTree(ours.Root), ours.Root.ID, OrphanRootReplaced)
		root := cloneTree(theirs.Root)
		return &Document{Root: root}, missingRefs(root, orphans), nil
	}

	cur := cloneTree(ours.Root)
	var prune func(n *Node)
	prune = func(n *Node) {
		kept := n.Children[:0:0]
		for _, c := range n.Children {
			if c.Origin == OriginPublic {
				if _, ok := ti[c.ID]; ok {
					// réapparu dans public : redevient un nœud public ordinaire
					// (EnforceSecureRights reprend son contenu et sa place).
					c.Retained = false
				} else if !c.Retained {
					collect(c, c.ID, OrphanAncestorDeleted)
					continue
				}
			}
			kept = append(kept, c)
			prune(c)
		}
		n.Children = kept
	}
	prune(cur)

	// Un nœud public devenu texte ne peut plus porter d'enfants.
	var textual func(n *Node)
	textual = func(n *Node) {
		if t := ti[n.ID]; n.Origin == OriginPublic && t != nil && t.n.Text != "" {
			kept := n.Children[:0:0]
			for _, c := range n.Children {
				if c.Origin == OriginSecure {
					e := oi[c.ID]
					orphans = append(orphans, Orphan{Node: c, Path: e.path, ParentID: e.parentID(), AncestorID: n.ID, Reason: OrphanBecameText})
				} else {
					kept = append(kept, c)
				}
			}
			n.Children = kept
		}
		for _, c := range n.Children {
			textual(c)
		}
	}
	textual(cur)

	orphans = refOrphans(cur, oi, orphans)

	out := &Document{Root: cur}
	if _, err := enforceSecureRights(theirs, out, true); err != nil {
		return nil, nil, err
	}
	if !sameTree(PublicView(out).Root, theirs.Root) {
		return nil, nil, fmt.Errorf("%w: le squelette public fusionné diffère de la version publique", ErrInvalidModel)
	}
	return out, orphans, nil
}

// refOrphans détache de cur les nœuds secure qui référencent un nœud absent
// de cur (supprimé dans public, ou lui-même orphelin), jusqu'à stabilité, puis
// renseigne Orphan.Refs de tous les orphelins.
func refOrphans(cur *Node, oi map[string]*entry, orphans []Orphan) []Orphan {
	for {
		have := map[string]*Node{}
		parent := map[*Node]*Node{}
		var index func(n, p *Node)
		index = func(n, p *Node) {
			have[n.ID], parent[n] = n, p
			for _, c := range n.Children {
				index(c, n)
			}
		}
		index(cur, nil)

		var found []*Node
		var missing []string
		var walk func(n *Node)
		walk = func(n *Node) {
			if n.Origin == OriginSecure && parent[n] != nil {
				for _, r := range n.Refs {
					if have[r.ID] == nil {
						found, missing = append(found, n), append(missing, r.ID)
						return // le sous-arbre part avec lui
					}
				}
			}
			for _, c := range n.Children {
				walk(c)
			}
		}
		walk(cur)
		if len(found) == 0 {
			break
		}
		for i, n := range found {
			removeChild(parent[n], n)
			// ancêtre : le plus haut nœud absent au-dessus du nœud référencé.
			anc := missing[i]
			if e := oi[anc]; e != nil && e.n.Origin == OriginPublic {
				for e.parent != nil && have[e.parent.n.ID] == nil {
					e = e.parent
				}
				anc = e.n.ID
			}
			path, pid := "", parent[n].ID
			if e := oi[n.ID]; e != nil {
				path, pid = e.path, e.parentID()
			}
			orphans = append(orphans, Orphan{Node: n, Path: path, ParentID: pid, AncestorID: anc, Reason: OrphanRefDeleted})
		}
	}
	return missingRefs(cur, orphans)
}

// missingRefs renseigne Orphan.Refs : références sortant du sous-arbre
// orphelin vers un nœud absent du résultat (root).
func missingRefs(root *Node, orphans []Orphan) []Orphan {
	have := map[string]*Node{}
	collect(root, have)
	for i := range orphans {
		inside := map[string]*Node{}
		collect(orphans[i].Node, inside)
		seen := map[string]bool{}
		var refs []string
		var walk func(n *Node)
		walk = func(n *Node) {
			for _, r := range n.Refs {
				if inside[r.ID] == nil && have[r.ID] == nil && !seen[r.ID] {
					seen[r.ID] = true
					refs = append(refs, r.ID)
				}
			}
			for _, c := range n.Children {
				walk(c)
			}
		}
		walk(orphans[i].Node)
		slices.Sort(refs)
		orphans[i].Refs = refs
	}
	return orphans
}

func sameTree(a, b *Node) bool {
	if !sameOwn(a, b) || a.ID != b.ID || len(a.Children) != len(b.Children) {
		return false
	}
	for i := range a.Children {
		if !sameTree(a.Children[i], b.Children[i]) {
			return false
		}
	}
	return true
}

// Reattachment indique où un orphelin a été rattaché.
type Reattachment struct {
	OrphanID string
	Path     string // chemin d'origine
	ParentID string // nouveau parent dans le document fusionné
}

// ReattachOrphans rattache chaque orphelin à son plus proche ancêtre (dans
// ours) encore présent et capable d'avoir des enfants, à défaut à la racine.
// merged est modifié sur place.
func ReattachOrphans(merged, ours *Document, orphans []Orphan) ([]Reattachment, error) {
	oi, _, err := indexDoc(ours)
	if err != nil {
		return nil, err
	}
	mi := map[string]*Node{}
	collect(merged.Root, mi)
	var res []Reattachment
	for _, o := range orphans {
		target := merged.Root
		for p := oi[o.ParentID]; p != nil; p = p.parent {
			if n := mi[p.n.ID]; n != nil && n.Text == "" {
				target = n
				break
			}
		}
		if target.Text != "" {
			return nil, fmt.Errorf("%w: aucun parent possible pour %s", ErrInvalidModel, o.Path)
		}
		target.Children = append(target.Children, o.Node)
		collect(o.Node, mi)
		res = append(res, Reattachment{OrphanID: o.Node.ID, Path: o.Path, ParentID: target.ID})
	}
	return res, nil
}

// OrphanIDs retourne les identifiants des racines d'orphelins, triés.
func OrphanIDs(os []Orphan) []string {
	ids := make([]string, 0, len(os))
	for _, o := range os {
		ids = append(ids, o.Node.ID)
	}
	slices.Sort(ids)
	return ids
}
