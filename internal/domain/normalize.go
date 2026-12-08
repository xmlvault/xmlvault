package domain

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// NormalizeReport résume ce que la normalisation a corrigé.
type NormalizeReport struct {
	Assigned  int // nœuds ayant reçu un nouvel id (nouveaux, id inconnu/forgé/dupliqué)
	Restored  int // nœuds dont origin ou retained ont été remis à la valeur connue
	Rematched int // nœuds sans id retrouvés par appariement de repli
}

// Changed indique si la normalisation a modifié le document.
func (r NormalizeReport) Changed() bool { return r.Assigned+r.Restored+r.Rematched > 0 }

// Normalize attribue et restaure les attributs vault:* de cur (modifié sur
// place) : un client ne peut ni forger ni modifier ces attributs.
//
//   - prev : dernier état normalisé accepté (ids déjà attribués, non
//     committés) ; base : dernier commit de la branche. Les deux peuvent être nil
//     (les deux nil : amorçage d'un document neuf). prev l'emporte sur base.
//   - Un nœud dont l'id est connu et utilisé une seule fois garde cet id et
//     récupère origin/retained connus. Tout autre nœud reçoit newID() et
//     l'origine du dossier (level).
//   - Repli pour les éditeurs qui suppriment les vault:* : les nœuds sans id
//     sont appariés aux nœuds non appariés du même parent (structure de prev,
//     sinon base) par contenu identique, puis par nom et position si les
//     effectifs concordent. En cas d'ambiguïté, le nœud est traité comme neuf.
//   - Les références (vault:refs) d'un nœud connu sont celles connues ; un
//     nœud neuf n'en a pas : le format XML ne permet pas d'en déclarer.
func Normalize(cur, prev, base *Document, level Origin, newID func() string) NormalizeReport {
	var rep NormalizeReport
	known := map[string]*Node{}
	for _, d := range []*Document{base, prev} {
		if d != nil && d.Root != nil {
			collect(d.Root, known)
		}
	}
	structure := prev
	if structure == nil {
		structure = base
	}
	refByID := map[string]*Node{}
	if structure != nil && structure.Root != nil {
		collect(structure.Root, refByID)
	}

	// Passe 1 : appariement par id.
	used := map[string]bool{}
	var pass1 func(n *Node)
	pass1 = func(n *Node) {
		if _, ok := known[n.ID]; ok && n.ID != "" && !used[n.ID] {
			used[n.ID] = true
		} else {
			n.ID = ""
		}
		for _, c := range n.Children {
			pass1(c)
		}
	}
	pass1(cur.Root)

	// Passe 2 : appariement de repli, de haut en bas.
	rematched := map[*Node]bool{}
	if structure != nil && structure.Root != nil {
		if cur.Root.ID == "" && structure.Root.Name == cur.Root.Name && !used[structure.Root.ID] {
			cur.Root.ID = structure.Root.ID
			used[cur.Root.ID] = true
			rematched[cur.Root] = true
		}
		var rematch func(c *Node)
		rematch = func(c *Node) {
			if ref, ok := refByID[c.ID]; ok && c.ID != "" {
				matchChildren(c, ref, used, rematched)
			}
			for _, ch := range c.Children {
				rematch(ch)
			}
		}
		rematch(cur.Root)
	}

	// Attribution finale.
	var assign func(n *Node)
	assign = func(n *Node) {
		if n.ID == "" {
			n.ID, n.Origin, n.Retained, n.Refs = newID(), level, false, nil
			rep.Assigned++
		} else {
			k := known[n.ID]
			if rematched[n] {
				rep.Rematched++
				n.Origin, n.Retained, n.Refs = k.Origin, k.Retained, cloneRefs(k.Refs)
			} else if n.Origin != k.Origin || n.Retained != k.Retained || !slices.Equal(n.Refs, k.Refs) {
				n.Origin, n.Retained, n.Refs = k.Origin, k.Retained, cloneRefs(k.Refs)
				rep.Restored++
			}
		}
		for _, c := range n.Children {
			assign(c)
		}
	}
	assign(cur.Root)
	return rep
}

func collect(n *Node, into map[string]*Node) {
	if n.ID != "" {
		into[n.ID] = n
	}
	for _, c := range n.Children {
		collect(c, into)
	}
}

// matchChildren apparie les enfants sans id de c aux enfants non appariés de ref.
func matchChildren(c, ref *Node, used map[string]bool, rematched map[*Node]bool) {
	var unmatched, cand []*Node
	for _, ch := range c.Children {
		if ch.ID == "" {
			unmatched = append(unmatched, ch)
		}
	}
	for _, r := range ref.Children {
		if r.ID != "" && !used[r.ID] {
			cand = append(cand, r)
		}
	}
	if len(unmatched) == 0 || len(cand) == 0 {
		return
	}
	take := func(u, r *Node) {
		u.ID = r.ID
		used[r.ID] = true
		rematched[u] = true
	}
	// a) contenu identique (sous-arbre complet, hors vault:*)
	for _, u := range unmatched {
		key := subtreeKey(u)
		for i, r := range cand {
			if r.Name == u.Name && subtreeKey(r) == key {
				take(u, r)
				cand = append(cand[:i], cand[i+1:]...)
				break
			}
		}
	}
	// b) même nom, effectifs identiques : appariement par ordre
	left := unmatched[:0:0]
	for _, u := range unmatched {
		if u.ID == "" {
			left = append(left, u)
		}
	}
	names := map[string]bool{}
	for _, u := range left {
		names[u.Name] = true
	}
	var ordered []string
	for n := range names {
		ordered = append(ordered, n)
	}
	sort.Strings(ordered)
	for _, name := range ordered {
		var us, rs []*Node
		for _, u := range left {
			if u.Name == name {
				us = append(us, u)
			}
		}
		for _, r := range cand {
			if r.Name == name && !used[r.ID] {
				rs = append(rs, r)
			}
		}
		if len(us) == len(rs) {
			for i := range us {
				take(us[i], rs[i])
			}
		}
	}
}

func subtreeKey(n *Node) string {
	var b strings.Builder
	var walk func(n *Node)
	walk = func(n *Node) {
		b.WriteString("<" + n.Name)
		for _, a := range n.Attrs {
			b.WriteString("\x00" + a.Name + "=" + a.Value)
		}
		b.WriteString("\x01" + n.Text)
		for _, c := range n.Comments {
			b.WriteString("\x02" + c)
		}
		for _, c := range n.Children {
			walk(c)
		}
		b.WriteString(">")
	}
	walk(n)
	return b.String()
}

func cloneRefs(r []Ref) []Ref { return append([]Ref(nil), r...) }

// AssignOrigins est la normalisation des formats dont l'identité des nœuds
// est dérivée du fichier par le serveur (draw.io : ids des pages et des
// cellules), et non portée par des attributs vault:* : cur arrive avec des
// ids déjà attribués mais sans origine.
//
// Un nœud dont l'id est connu (prev l'emporte sur base) reprend son origine,
// son état « conservé » et ses commentaires connus (ils ne vivent que côté
// serveur) ; tout autre nœud prend l'origine du dossier. Les références
// viennent du fichier. Un id dupliqué est refusé (ErrInvalidModel).
func AssignOrigins(cur, prev, base *Document, level Origin) error {
	known := map[string]*Node{}
	for _, d := range []*Document{base, prev} {
		if d != nil && d.Root != nil {
			collect(d.Root, known)
		}
	}
	seen := map[string]bool{}
	var walk func(n *Node) error
	walk = func(n *Node) error {
		if !isUUID(n.ID) || seen[n.ID] {
			return fmt.Errorf("%w: identifiant absent ou dupliqué", ErrInvalidModel)
		}
		seen[n.ID] = true
		if k := known[n.ID]; k != nil {
			n.Origin, n.Retained = k.Origin, k.Retained
			n.Comments = append([]string(nil), k.Comments...)
		} else {
			n.Origin, n.Retained, n.Comments = level, false, nil
		}
		for _, c := range n.Children {
			if err := walk(c); err != nil {
				return err
			}
		}
		return nil
	}
	if cur == nil || cur.Root == nil {
		return fmt.Errorf("%w: document sans racine", ErrInvalidModel)
	}
	return walk(cur.Root)
}

// DropDanglingRefs retire les références des nœuds secure vers un nœud absent
// du document (une restauration ou une annulation de droits peut en créer).
// Invariant maintenu dans toute version committée : aucun nœud secure ne
// référence un nœud absent ; MergePublic s'appuie dessus. Retourne le nombre
// de références retirées.
func DropDanglingRefs(d *Document) int {
	have := map[string]*Node{}
	collect(d.Root, have)
	dropped := 0
	var walk func(n *Node)
	walk = func(n *Node) {
		if n.Origin == OriginSecure && len(n.Refs) > 0 {
			kept := n.Refs[:0:0]
			for _, r := range n.Refs {
				if have[r.ID] != nil {
					kept = append(kept, r)
				} else {
					dropped++
				}
			}
			if len(kept) == 0 {
				kept = nil
			}
			n.Refs = kept
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(d.Root)
	return dropped
}
