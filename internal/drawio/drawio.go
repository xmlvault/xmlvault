// Package drawio traduit un diagramme draw.io (fichier .drawio, racine
// <mxfile>) vers le modèle de nœuds du domaine, et inversement.
//
// Le fichier que les utilisateurs éditent reste un vrai .drawio : il ne porte
// aucun attribut vault:*. C'est la forme interne (domain.Marshal) qui est
// versionnée dans git. La traduction :
//
//   - identité : chaque nœud reçoit un vault:id dérivé (SHA-256) de l'id de
//     sa page et, pour une cellule, de son id draw.io. Il est donc stable d'un
//     enregistrement à l'autre, quel que soit l'éditeur ;
//   - structure : draw.io range toutes les cellules à plat sous <root> et les
//     relie par l'attribut parent. Ici, une cellule est imbriquée dans son
//     parent, ce qui permet à la fusion de voir qu'une cellule secure perd
//     son conteneur public ;
//   - références : source et target (extrémités d'une flèche) deviennent des
//     vault:refs vers la cellule visée. Une référence vers une cellule absente
//     est abandonnée (draw.io la traite comme une extrémité libre) ;
//   - contenu propre : les éléments enfants d'une cellule (mxGeometry,
//     points, et le mxCell interne d'un <object>/<UserObject>) sont sérialisés
//     dans l'attribut réservé _inner. Une cellule conservée par arbitrage garde
//     ainsi sa géométrie ;
//   - données de vue : les attributs de <mxfile> (horodatage, version de
//     l'éditeur) et dx/dy de <mxGraphModel> (défilement) changent à chaque
//     enregistrement ; ils sont ignorés, sinon un simple défilement serait
//     une modification d'un nœud public ;
//   - pages compressées (ancien format) : décompressées à la lecture ; le
//     serveur écrit toujours en clair, avec compressed="false".
//
// Les commentaires XML ne sont pas lus (draw.io n'en écrit pas) : ceux des
// nœuds conservés vivent côté serveur (domain.AssignOrigins).
package drawio

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/xmlvault/xmlvault/internal/domain"
)

// InnerAttr est l'attribut réservé qui porte le contenu propre d'une cellule.
const InnerAttr = "_inner"

// ErrFormat signale un fichier qui n'a pas la structure d'un diagramme draw.io.
var ErrFormat = errors.New("diagramme draw.io invalide")

// FormatError précise ErrFormat. Son motif ne contient jamais de contenu du
// fichier : il peut être montré aux utilisateurs du dossier.
type FormatError struct{ Msg string }

func (e *FormatError) Error() string        { return ErrFormat.Error() + " : " + e.Msg }
func (e *FormatError) Is(target error) bool { return target == ErrFormat }

// SafeReason est le motif affiché dans l'état du dossier.
func (e *FormatError) SafeReason() string { return e.Error() }

func formatErr(msg string) error { return &FormatError{Msg: msg} }

// refAttrs sont les attributs de cellule qui désignent une autre cellule.
var refAttrs = []string{"source", "target"}

func isCellName(name string) bool {
	return name == "mxCell" || name == "object" || name == "UserObject"
}

// deriveID calcule un vault:id stable (format UUID, version 8) à partir de parts.
func deriveID(parts ...string) string {
	h := sha256.Sum256([]byte("xmlvault/drawio\x00" + strings.Join(parts, "\x00")))
	b := h[:16]
	b[6] = b[6]&0x0f | 0x80
	b[8] = b[8]&0x3f | 0x80
	s := hex.EncodeToString(b)
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32]
}

// Decode lit un fichier .drawio non fiable (parseur durci du domaine, mêmes
// limites) et retourne sa forme interne : ids attribués, origines vides.
func Decode(data []byte, lim domain.Limits) (*domain.Document, error) {
	raw, err := domain.Parse(bytes.NewReader(data), lim)
	if err != nil {
		return nil, err
	}
	if raw.Root.Name != "mxfile" {
		return nil, formatErr("la racine doit être <mxfile>")
	}
	if raw.Root.Text != "" {
		return nil, formatErr("texte inattendu sous <mxfile>")
	}
	out := &domain.Node{Name: "mxfile", ID: deriveID("mxfile")}
	pages := map[string]bool{}
	for _, d := range raw.Root.Children {
		if d.Name != "diagram" {
			return nil, formatErr("seules des pages <diagram> sont admises sous <mxfile>")
		}
		pid := d.Attr("id")
		if pid == "" {
			return nil, formatErr("page sans id")
		}
		if pages[pid] {
			return nil, formatErr("deux pages ont le même id")
		}
		pages[pid] = true
		page := &domain.Node{Name: "diagram", ID: deriveID("diagram", pid), Attrs: d.Attrs}

		var model *domain.Node
		switch {
		case len(d.Children) == 1 && d.Children[0].Name == "mxGraphModel":
			model = d.Children[0]
		case len(d.Children) == 0 && d.Text != "":
			if model, err = inflate(d.Text, lim); err != nil {
				return nil, err
			}
		case len(d.Children) == 0:
			// page vide
		default:
			return nil, formatErr("contenu de page inattendu")
		}
		if model != nil {
			m, err := decodeModel(model, pid, lim)
			if err != nil {
				return nil, err
			}
			page.Children = []*domain.Node{m}
		}
		out.Children = append(out.Children, page)
	}
	return &domain.Document{Root: out}, nil
}

// inflate décode une page compressée : base64, deflate brut, puis
// encodage URI (comme decodeURIComponent).
func inflate(text string, lim domain.Limits) (*domain.Node, error) {
	z, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return nil, formatErr("page compressée illisible")
	}
	r := flate.NewReader(bytes.NewReader(z))
	defer r.Close()
	plain, err := io.ReadAll(io.LimitReader(r, lim.MaxBytes+1))
	if err != nil {
		return nil, formatErr("page compressée illisible")
	}
	if int64(len(plain)) > lim.MaxBytes {
		return nil, domain.ErrTooLarge
	}
	s, err := url.PathUnescape(string(plain))
	if err != nil {
		return nil, formatErr("page compressée illisible")
	}
	d, err := domain.Parse(strings.NewReader(s), lim)
	if err != nil {
		return nil, err
	}
	if d.Root.Name != "mxGraphModel" {
		return nil, formatErr("page compressée sans <mxGraphModel>")
	}
	return d.Root, nil
}

type cellInfo struct {
	node   *domain.Node
	parent string
	refs   map[string]string // nom → id draw.io visé
}

func decodeModel(m *domain.Node, pid string, lim domain.Limits) (*domain.Node, error) {
	if m.Text != "" || len(m.Children) != 1 || m.Children[0].Name != "root" {
		return nil, formatErr("<mxGraphModel> doit contenir un unique <root>")
	}
	mn := &domain.Node{Name: "mxGraphModel", ID: deriveID("model", pid)}
	for _, a := range m.Attrs {
		if a.Name != "dx" && a.Name != "dy" {
			mn.Attrs = append(mn.Attrs, a)
		}
	}
	r := m.Children[0]
	if r.Text != "" {
		return nil, formatErr("texte inattendu sous <root>")
	}
	rn := &domain.Node{Name: "root", ID: deriveID("root", pid), Attrs: r.Attrs}
	mn.Children = []*domain.Node{rn}

	cells := map[string]*cellInfo{}
	var order []*cellInfo
	for _, c := range r.Children {
		ci, id, err := decodeCell(c, pid, lim)
		if err != nil {
			return nil, err
		}
		if cells[id] != nil {
			return nil, formatErr("deux cellules ont le même id")
		}
		cells[id] = ci
		order = append(order, ci)
	}
	for _, ci := range order {
		if ci.parent == "" {
			rn.Children = append(rn.Children, ci.node)
			continue
		}
		p := cells[ci.parent]
		if p == nil {
			return nil, formatErr("cellule rattachée à un parent inconnu")
		}
		p.node.Children = append(p.node.Children, ci.node)
	}
	// Toute cellule doit descendre de <root> (pas de cycle), sans dépasser
	// la profondeur admise une fois la forme interne relue.
	reached := 0
	var walk func(n *domain.Node, depth int) error
	walk = func(n *domain.Node, depth int) error {
		if depth > lim.MaxDepth {
			return domain.ErrTooDeep
		}
		for _, c := range n.Children {
			reached++
			if err := walk(c, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	// mxfile, diagram, mxGraphModel, root : 4 niveaux au-dessus des cellules
	if err := walk(rn, 4); err != nil {
		return nil, err
	}
	if reached != len(order) {
		return nil, formatErr("cycle dans les parents des cellules")
	}
	for _, ci := range order {
		for _, name := range refAttrs {
			target, ok := ci.refs[name]
			if !ok {
				continue
			}
			if t := cells[target]; t != nil {
				ci.node.Refs = append(ci.node.Refs, domain.Ref{Name: name, ID: t.node.ID})
			}
		}
	}
	return mn, nil
}

// decodeCell lit une cellule : <mxCell id>, ou <object id>/<UserObject id>
// qui enveloppe un unique <mxCell> sans id (cellule à propriétés).
func decodeCell(c *domain.Node, pid string, lim domain.Limits) (*cellInfo, string, error) {
	if !isCellName(c.Name) {
		return nil, "", formatErr("élément inattendu sous <root>")
	}
	id := c.Attr("id")
	if id == "" {
		return nil, "", formatErr("cellule sans id")
	}
	if c.Text != "" {
		return nil, "", formatErr("texte inattendu dans une cellule")
	}
	if hasAttr(c, InnerAttr) {
		return nil, "", formatErr("attribut réservé " + InnerAttr)
	}
	inner := c
	if c.Name != "mxCell" {
		if len(c.Children) != 1 || c.Children[0].Name != "mxCell" || hasAttr(c.Children[0], "id") {
			return nil, "", formatErr("<" + c.Name + "> doit envelopper un unique <mxCell> sans id")
		}
		inner = c.Children[0]
	}
	for _, ch := range inner.Children {
		if err := noCells(ch); err != nil {
			return nil, "", err
		}
	}

	ci := &cellInfo{refs: map[string]string{}}
	var kept []domain.Attr
	for _, a := range inner.Attrs {
		switch {
		case a.Name == "parent":
			ci.parent = a.Value
		case slices.Contains(refAttrs, a.Name):
			ci.refs[a.Name] = a.Value
		default:
			kept = append(kept, a)
		}
	}
	inner.Attrs = kept

	n := &domain.Node{Name: c.Name, ID: deriveID("cell", pid, id), Attrs: append([]domain.Attr(nil), c.Attrs...)}
	if len(c.Children) > 0 {
		var b strings.Builder
		for _, ch := range c.Children {
			writeCompact(&b, ch)
		}
		if b.Len() > lim.MaxAttrLen {
			return nil, "", domain.ErrAttrTooLong
		}
		n.Attrs = append(n.Attrs, domain.Attr{Name: InnerAttr, Value: b.String()})
		sort.Slice(n.Attrs, func(i, j int) bool { return n.Attrs[i].Name < n.Attrs[j].Name })
	}
	ci.node = n
	return ci, id, nil
}

func hasAttr(n *domain.Node, name string) bool {
	return slices.ContainsFunc(n.Attrs, func(a domain.Attr) bool { return a.Name == name })
}

// noCells refuse une cellule cachée dans le contenu propre d'une autre.
func noCells(n *domain.Node) error {
	if isCellName(n.Name) {
		return formatErr("cellule imbriquée dans le contenu d'une cellule")
	}
	for _, c := range n.Children {
		if err := noCells(c); err != nil {
			return err
		}
	}
	return nil
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func writeAttrs(b *strings.Builder, attrs []domain.Attr) {
	for _, a := range attrs {
		b.WriteString(" " + a.Name + `="` + esc(a.Value) + `"`)
	}
}

// writeCompact sérialise un élément sans espaces (forme canonique de _inner).
func writeCompact(b *strings.Builder, n *domain.Node) {
	b.WriteString("<" + n.Name)
	writeAttrs(b, n.Attrs)
	if len(n.Children) == 0 && n.Text == "" {
		b.WriteString("/>")
		return
	}
	b.WriteString(">" + esc(n.Text))
	for _, c := range n.Children {
		writeCompact(b, c)
	}
	b.WriteString("</" + n.Name + ">")
}

// writeIndented sérialise un élément indenté (fichier écrit pour draw.io).
func writeIndented(b *strings.Builder, n *domain.Node, depth int) {
	pad := strings.Repeat("  ", depth)
	b.WriteString(pad + "<" + n.Name)
	writeAttrs(b, n.Attrs)
	switch {
	case len(n.Children) == 0 && n.Text == "":
		b.WriteString(" />\n")
	case len(n.Children) == 0:
		b.WriteString(">" + esc(n.Text) + "</" + n.Name + ">\n")
	default:
		b.WriteString(">\n")
		for _, c := range n.Children {
			writeIndented(b, c, depth+1)
		}
		b.WriteString(pad + "</" + n.Name + ">\n")
	}
}

// Encode produit le fichier .drawio d'un document interne (issu de Decode,
// éventuellement fusionné ou arbitré). Le contenu de _inner est relu et
// contrôlé, jamais recopié tel quel.
func Encode(d *domain.Document) ([]byte, error) {
	if d == nil || d.Root == nil || d.Root.Name != "mxfile" {
		return nil, formatErr("document interne sans racine <mxfile>")
	}
	var b strings.Builder
	b.WriteString(`<mxfile compressed="false">` + "\n")
	for _, page := range d.Root.Children {
		if page.Name != "diagram" {
			return nil, formatErr("page attendue sous <mxfile>")
		}
		if len(page.Children) == 0 {
			writeIndented(&b, &domain.Node{Name: "diagram", Attrs: page.Attrs}, 1)
			continue
		}
		model := page.Children[0]
		if len(page.Children) != 1 || model.Name != "mxGraphModel" || len(model.Children) != 1 || model.Children[0].Name != "root" {
			return nil, formatErr("structure de page interne invalide")
		}
		root := model.Children[0]
		ids := map[string]string{} // vault:id → id draw.io
		var index func(n *domain.Node)
		index = func(n *domain.Node) {
			if id := n.Attr("id"); id != "" {
				ids[n.ID] = id
			}
			for _, c := range n.Children {
				index(c)
			}
		}
		for _, c := range root.Children {
			index(c)
		}

		b.WriteString("  <diagram")
		writeAttrs(&b, page.Attrs)
		b.WriteString(">\n    <mxGraphModel")
		writeAttrs(&b, model.Attrs)
		b.WriteString(">\n      <root")
		writeAttrs(&b, root.Attrs)
		b.WriteString(">\n")
		for _, c := range root.Children {
			if err := encodeCell(&b, c, "", ids); err != nil {
				return nil, err
			}
		}
		b.WriteString("      </root>\n    </mxGraphModel>\n  </diagram>\n")
	}
	b.WriteString("</mxfile>\n")
	return []byte(b.String()), nil
}

func encodeCell(b *strings.Builder, n *domain.Node, parent string, ids map[string]string) error {
	id := n.Attr("id")
	if !isCellName(n.Name) || id == "" {
		return formatErr("cellule interne invalide")
	}
	var links []domain.Attr
	if parent != "" {
		links = append(links, domain.Attr{Name: "parent", Value: parent})
	}
	for _, r := range n.Refs {
		if !slices.Contains(refAttrs, r.Name) {
			return formatErr("référence interne inconnue")
		}
		if t, ok := ids[r.ID]; ok {
			links = append(links, domain.Attr{Name: r.Name, Value: t})
		}
	}

	el := &domain.Node{Name: n.Name}
	var children []*domain.Node
	for _, a := range n.Attrs {
		switch {
		case a.Name == InnerAttr:
			kids, err := parseInner(a.Value)
			if err != nil {
				return err
			}
			children = kids
		case a.Name == "parent" || slices.Contains(refAttrs, a.Name):
			return formatErr("attribut de liaison dans une cellule interne")
		default:
			el.Attrs = append(el.Attrs, a)
		}
	}
	holder, content := el, children
	if n.Name != "mxCell" {
		if len(children) != 1 || children[0].Name != "mxCell" || hasAttr(children[0], "id") {
			return formatErr("<" + n.Name + "> interne sans <mxCell>")
		}
		holder, content = children[0], children[0].Children
	}
	for _, c := range content {
		if err := noCells(c); err != nil {
			return err
		}
	}
	for _, a := range holder.Attrs {
		if a.Name == "parent" || slices.Contains(refAttrs, a.Name) {
			return formatErr("attribut de liaison dans une cellule interne")
		}
	}
	holder.Attrs = append(holder.Attrs, links...)
	sort.Slice(holder.Attrs, func(i, j int) bool { return holder.Attrs[i].Name < holder.Attrs[j].Name })
	el.Children = children
	writeIndented(b, el, 4)

	for _, c := range n.Children {
		if err := encodeCell(b, c, id, ids); err != nil {
			return err
		}
	}
	return nil
}

// parseInner relit le contenu propre d'une cellule.
func parseInner(s string) ([]*domain.Node, error) {
	lim := domain.DefaultLimits()
	lim.MaxBytes = int64(len(s)) + 64
	lim.MaxAttrLen = len(s) + 64
	d, err := domain.Parse(strings.NewReader("<inner>"+s+"</inner>"), lim)
	if err != nil {
		return nil, formatErr("contenu de cellule interne illisible")
	}
	if d.Root.Text != "" {
		return nil, formatErr("contenu de cellule interne invalide")
	}
	return d.Root.Children, nil
}

// Codec branche le format draw.io sur l'ingestion (ingest.Codec).
type Codec struct{}

// Decode : voir Decode.
func (Codec) Decode(data []byte, lim domain.Limits) (*domain.Document, error) {
	return Decode(data, lim)
}

// Encode : voir Encode.
func (Codec) Encode(d *domain.Document) ([]byte, error) { return Encode(d) }

// Prepare attribue les origines (domain.AssignOrigins). Le fichier ne porte
// aucun attribut du serveur : il n'a jamais besoin d'être réécrit pour cela.
func (Codec) Prepare(cur, prev, base *domain.Document, level domain.Origin, _ func() string) (bool, error) {
	return false, domain.AssignOrigins(cur, prev, base, level)
}

// Canonical vaut false : après un commit, le fichier de l'utilisateur est
// laissé tel quel (draw.io ne verrait pas une réécriture et signalerait un
// conflit au prochain enregistrement).
func (Codec) Canonical() bool { return false }

// Limits adapte des limites au format : les libellés HTML et les images
// intégrées de draw.io dépassent vite la longueur d'attribut par défaut.
func Limits(l domain.Limits) domain.Limits {
	if int64(l.MaxAttrLen) < l.MaxBytes {
		l.MaxAttrLen = int(l.MaxBytes)
	}
	return l
}

// Validator contrôle qu'un document interne (domain.Marshal) est exactement
// la traduction d'un fichier draw.io : il doit pouvoir être écrit (Encode),
// et sa relecture (Decode) doit redonner les mêmes nœuds, ids compris. Une
// version committée, fusionnée ou arbitrée (fusion manuelle) qui ne
// respecterait pas cette règle changerait d'identité au premier
// enregistrement. Next, s'il est fourni (schéma XSD), est appliqué ensuite.
type Validator struct {
	Limits domain.Limits
	Next   interface{ Validate([]byte) error }
}

// Validate : voir Validator.
func (v Validator) Validate(b []byte) error {
	d, err := domain.Parse(bytes.NewReader(b), v.Limits)
	if err != nil {
		return err
	}
	file, err := Encode(d)
	if err != nil {
		return err
	}
	back, err := Decode(file, v.Limits)
	if err != nil {
		return err
	}
	if !sameShape(d.Root, back.Root) {
		return formatErr("la version ne correspond pas à un fichier draw.io (identifiants ou références)")
	}
	if v.Next != nil {
		return v.Next.Validate(b)
	}
	return nil
}

// sameShape compare deux arbres hors origine, état conservé et commentaires
// (portés par le serveur, pas par le fichier).
func sameShape(a, b *domain.Node) bool {
	if a.Name != b.Name || a.ID != b.ID || a.Text != b.Text || !slices.Equal(a.Attrs, b.Attrs) ||
		!slices.Equal(a.Refs, b.Refs) || len(a.Children) != len(b.Children) {
		return false
	}
	for i := range a.Children {
		if !sameShape(a.Children[i], b.Children[i]) {
			return false
		}
	}
	return true
}
