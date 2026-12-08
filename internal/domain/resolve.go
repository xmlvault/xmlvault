package domain

import (
	"errors"
	"fmt"
	"slices"
)

// RetainedComment accompagne tout nœud conservé (vault:retained="true") ;
// sérialisé « <!-- conservé : utilisé par un niveau supérieur --> ».
const RetainedComment = " conservé : utilisé par un niveau supérieur "

// ErrDecision signale une décision d'arbitrage invalide ou incomplète.
var ErrDecision = errors.New("décision d'arbitrage invalide")

// DecisionKind est le choix de l'admin pour un nœud secure orphelin.
type DecisionKind string

const (
	// DecideAcceptDeletion : la suppression publique l'emporte, le sous-arbre
	// secure orphelin est supprimé.
	DecideAcceptDeletion DecisionKind = "accept_deletion"
	// DecideKeep : l'ancêtre public supprimé est conservé dans secure, marqué
	// vault:retained="true", avec le sous-arbre secure. Seulement pour un
	// ancêtre supprimé (pas pour un nœud devenu texte ni une racine remplacée)
	// ou une référence vers un nœud disparu. Les nœuds publics supprimés que
	// le sous-arbre référence sont conservés de la même façon.
	DecideKeep DecisionKind = "keep"
	// DecideMove : le sous-arbre secure est rattaché, en dernier enfant, sous
	// TargetID (vide : plus proche ancêtre encore présent, à défaut la racine).
	DecideMove DecisionKind = "move"
)

// Decision est l'arbitrage d'un orphelin, désigné par l'id de sa racine.
type Decision struct {
	OrphanID string
	Kind     DecisionKind
	TargetID string // DecideMove uniquement
}

// DefaultDecisions propose un arbitrage : conserver quand c'est possible,
// sinon rattacher au plus proche ancêtre.
func DefaultDecisions(orphans []Orphan) []Decision {
	out := make([]Decision, 0, len(orphans))
	for _, o := range orphans {
		k := DecideMove
		if o.Reason == OrphanAncestorDeleted || o.Reason == OrphanRefDeleted {
			k = DecideKeep
		}
		out = append(out, Decision{OrphanID: o.Node.ID, Kind: k})
	}
	return out
}

func decisionErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrDecision, fmt.Sprintf(format, a...))
}

// markRetained marque un nœud conservé et lui ajoute le commentaire explicatif.
func markRetained(n *Node) {
	n.Retained = true
	if !slices.Contains(n.Comments, RetainedComment) {
		n.Comments = append(n.Comments, RetainedComment)
	}
}

// ResolveOrphans applique les décisions de l'admin à merged (résultat de
// MergePublic(_, ours, _), modifié sur place). Chaque orphelin doit recevoir
// exactement une décision. Les conservations sont appliquées avant les
// déplacements : un déplacement peut viser un nœud conservé.
func ResolveOrphans(merged, ours *Document, orphans []Orphan, decisions []Decision) error {
	byID := map[string]Orphan{}
	for _, o := range orphans {
		byID[o.Node.ID] = o
	}
	dec := map[string]Decision{}
	for _, d := range decisions {
		if _, ok := byID[d.OrphanID]; !ok {
			return decisionErr("nœud %q absent du conflit", d.OrphanID)
		}
		if _, dup := dec[d.OrphanID]; dup {
			return decisionErr("plusieurs décisions pour %s", d.OrphanID)
		}
		switch d.Kind {
		case DecideAcceptDeletion:
		case DecideMove:
			if byID[d.OrphanID].Reason == OrphanRefDeleted {
				return decisionErr("%s référence un nœud disparu : le conserver ou accepter la suppression", d.OrphanID)
			}
		case DecideKeep:
			if r := byID[d.OrphanID].Reason; r != OrphanAncestorDeleted && r != OrphanRefDeleted {
				return decisionErr("%s ne peut pas être conservé (%s) : le déplacer ou accepter la suppression", d.OrphanID, byID[d.OrphanID].Reason)
			}
		default:
			return decisionErr("type de décision inconnu %q", d.Kind)
		}
		if d.Kind != DecideMove && d.TargetID != "" {
			return decisionErr("cible inattendue pour %s", d.OrphanID)
		}
		dec[d.OrphanID] = d
	}
	for _, o := range orphans {
		if _, ok := dec[o.Node.ID]; !ok {
			return decisionErr("aucune décision pour %s", o.Path)
		}
	}

	oi, _, err := indexDoc(ours)
	if err != nil {
		return err
	}
	mi := map[string]*Node{}
	collect(merged.Root, mi)

	// 1. Conservations, regroupées par ancêtre public supprimé.
	keepRoot := map[string]bool{} // racines d'orphelins conservées sous un ancêtre rétabli
	needed := map[string]bool{}   // nœuds publics supprimés à conserver
	var ancestors []string
	isTop := map[string]bool{}
	chain := func(from *entry, top string) {
		if !isTop[top] {
			isTop[top] = true
			ancestors = append(ancestors, top)
		}
		for p := from; p != nil; p = p.parent {
			needed[p.n.ID] = true
			if p.n.ID == top {
				break
			}
		}
	}
	for _, o := range orphans {
		if dec[o.Node.ID].Kind != DecideKeep {
			continue
		}
		if o.Reason == OrphanAncestorDeleted {
			keepRoot[o.Node.ID] = true
			chain(oi[o.ParentID], o.AncestorID)
		}
		// nœuds publics supprimés référencés : conservés eux aussi (un nœud
		// secure référencé dépend de sa propre décision).
		for _, id := range o.Refs {
			e := oi[id]
			if e == nil || e.n.Origin != OriginPublic {
				continue
			}
			top := e
			for top.parent != nil && mi[top.parent.n.ID] == nil {
				top = top.parent
			}
			chain(e, top.n.ID)
		}
	}
	var build func(n *Node) *Node
	build = func(n *Node) *Node {
		c := cloneOwn(n)
		markRetained(c)
		for _, ch := range n.Children {
			switch {
			case ch.Origin == OriginSecure && keepRoot[ch.ID]:
				c.Children = append(c.Children, cloneTree(byID[ch.ID].Node))
			case ch.Origin == OriginPublic && needed[ch.ID]:
				c.Children = append(c.Children, build(ch))
			}
		}
		return c
	}
	for _, aid := range ancestors {
		ae := oi[aid]
		if ae == nil || ae.parent == nil {
			return decisionErr("ancêtre %s introuvable", aid)
		}
		parent := mi[ae.parentID()]
		if parent == nil || parent.Text != "" {
			return decisionErr("impossible de conserver %s : son parent n'existe plus ou est devenu un nœud texte", ae.path)
		}
		insertAfterSibling(parent, ae, build(ae.n), mi)
	}

	// Orphelins d'une référence conservés : remis à leur place d'origine,
	// dans l'ordre inverse de leur détection (un parent détaché après son
	// enfant doit être rétabli avant lui).
	for i := len(orphans) - 1; i >= 0; i-- {
		o := orphans[i]
		if dec[o.Node.ID].Kind != DecideKeep || o.Reason != OrphanRefDeleted {
			continue
		}
		e, parent := oi[o.Node.ID], mi[o.ParentID]
		if e == nil || parent == nil || parent.Text != "" {
			return decisionErr("impossible de conserver %s : son parent n'existe plus", o.Path)
		}
		insertAfterSibling(parent, e, cloneTree(o.Node), mi)
	}

	// 2. Déplacements.
	for _, o := range orphans {
		d := dec[o.Node.ID]
		if d.Kind != DecideMove {
			continue
		}
		var target *Node
		if d.TargetID != "" {
			target = mi[d.TargetID]
			if target == nil {
				return decisionErr("cible %q absente du résultat", d.TargetID)
			}
		} else {
			target = merged.Root
			for p := oi[o.ParentID]; p != nil; p = p.parent {
				if n := mi[p.n.ID]; n != nil && n.Text == "" {
					target = n
					break
				}
			}
		}
		if target.Text != "" {
			return decisionErr("la cible %s est un nœud texte", target.ID)
		}
		sub := cloneTree(o.Node)
		target.Children = append(target.Children, sub)
		collect(sub, mi)
	}
	return nil
}

// insertAfterSibling insère n sous parent, après le plus proche frère
// précédent (position e dans ours) encore présent, et l'indexe dans mi.
func insertAfterSibling(parent *Node, e *entry, n *Node, mi map[string]*Node) {
	at := 0
	for i := e.idx - 1; i >= 0 && at == 0; i-- {
		sib := e.parent.n.Children[i].ID
		for j, ch := range parent.Children {
			if ch.ID == sib {
				at = j + 1
				break
			}
		}
	}
	parent.Children = slices.Insert(parent.Children, at, n)
	collect(n, mi)
}

// PrepareManualResolution normalise un document fourni par l'admin pour
// résoudre un conflit : les vault:* sont attribués par le serveur (nœuds
// connus de ours ou theirs : origine connue ; nouveaux : secure), et tout
// nœud public absent de theirs (donc supprimé dans public) devient un nœud
// conservé. cur est modifié sur place. L'appelant vérifie ensuite le
// résultat avec CheckSecureResult.
func PrepareManualResolution(cur, ours, theirs *Document) error {
	if cur == nil || cur.Root == nil {
		return decisionErr("document vide")
	}
	Normalize(cur, ours, theirs, OriginSecure, NewUUID)
	ti, _, err := indexDoc(theirs)
	if err != nil {
		return err
	}
	var walk func(n *Node)
	walk = func(n *Node) {
		if n.Origin == OriginPublic {
			if _, ok := ti[n.ID]; ok {
				n.Retained = false
			} else {
				markRetained(n)
			}
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(cur.Root)
	return nil
}

// CheckSecureResult vérifie qu'un document secure arbitré est cohérent avec
// la version publique theirs : son squelette public est exactement theirs,
// il ne laisse aucun orphelin, et une nouvelle fusion n'y changerait rien.
func CheckSecureResult(res, theirs *Document) error {
	again, orphans, err := MergePublic(nil, res, theirs)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDecision, err)
	}
	if len(orphans) > 0 {
		return decisionErr("%d nœud(s) secure sans parent public ou référençant un nœud absent (%s)", len(orphans), orphans[0].Path)
	}
	cs, err := Diff(res, again)
	if err != nil {
		return err
	}
	if len(cs) > 0 {
		return decisionErr("le résultat modifie la version publique (%s %s)", cs[0].Kind, cs[0].Path)
	}
	return nil
}

// AdoptRetained recopie dans cur l'état « conservé » des nœuds publics que
// from marque vault:retained (rebase d'un fichier secure après un arbitrage).
// Retourne le nombre de nœuds mis à jour.
func AdoptRetained(cur, from *Document) int {
	fi := map[string]*Node{}
	collect(from.Root, fi)
	n := 0
	var walk func(x *Node)
	walk = func(x *Node) {
		if f := fi[x.ID]; f != nil && f.Retained && f.Origin == OriginPublic && x.Origin == OriginPublic && !sameOwn(x, f) {
			copyOwn(x, f)
			n++
		}
		for _, c := range x.Children {
			walk(c)
		}
	}
	walk(cur.Root)
	return n
}
