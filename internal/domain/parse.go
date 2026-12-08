package domain

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Limits borne les ressources consommées par le parseur.
type Limits struct {
	MaxBytes   int64
	MaxDepth   int
	MaxNodes   int
	MaxAttrLen int
}

// DefaultLimits retourne les limites par défaut (10 Mo, profondeur 64,
// 200 000 nœuds, attributs de 4 Ko).
func DefaultLimits() Limits {
	return Limits{MaxBytes: 10 << 20, MaxDepth: 64, MaxNodes: 200_000, MaxAttrLen: 4096}
}

func malformed(err error) error { return fmt.Errorf("%w: %v", ErrMalformed, err) }

// Parse lit un document XML non fiable. Toute DTD/entité est rejetée, les
// limites sont appliquées, et les attributs vault:* sont validés (mais pas
// encore normalisés : c'est le rôle de l'ingestion).
func Parse(r io.Reader, lim Limits) (*Document, error) {
	data, err := io.ReadAll(io.LimitReader(r, lim.MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("lecture: %w", err)
	}
	if int64(len(data)) > lim.MaxBytes {
		return nil, ErrTooLarge
	}

	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	dec.Entity = nil // aucune entité personnalisée

	var (
		root  *Node
		stack []*Node
		text  []*strings.Builder
		nodes int
	)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, malformed(err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, ErrDTD
		case xml.StartElement:
			if root != nil && len(stack) == 0 {
				return nil, malformed(errors.New("plusieurs éléments racine"))
			}
			nodes++
			if nodes > lim.MaxNodes {
				return nil, ErrTooManyNodes
			}
			if len(stack)+1 > lim.MaxDepth {
				return nil, ErrTooDeep
			}
			n, err := newNode(t, lim)
			if err != nil {
				return nil, err
			}
			if len(stack) == 0 {
				root = n
			} else {
				p := stack[len(stack)-1]
				p.Children = append(p.Children, n)
			}
			stack = append(stack, n)
			text = append(text, &strings.Builder{})
		case xml.EndElement:
			n := stack[len(stack)-1]
			s := strings.TrimSpace(text[len(text)-1].String())
			if s != "" && len(n.Children) > 0 {
				return nil, ErrMixedContent
			}
			n.Text = s
			stack = stack[:len(stack)-1]
			text = text[:len(text)-1]
		case xml.CharData:
			if len(stack) == 0 {
				if len(bytes.TrimSpace(t)) > 0 {
					return nil, malformed(errors.New("texte hors de la racine"))
				}
				continue
			}
			text[len(text)-1].Write(t)
		case xml.Comment:
			if len(stack) > 0 {
				n := stack[len(stack)-1]
				n.Comments = append(n.Comments, string(t))
			}
		case xml.ProcInst:
			// déclaration <?xml ...?> déjà vérifiée par le décodeur (encodage).
		}
	}
	if root == nil {
		return nil, malformed(errors.New("aucun élément racine"))
	}
	return &Document{Root: root}, nil
}

func newNode(se xml.StartElement, lim Limits) (*Node, error) {
	if se.Name.Space != "" {
		return nil, fmt.Errorf("%w: élément %q", ErrNamespace, se.Name.Local)
	}
	n := &Node{Name: se.Name.Local}
	seen := make(map[xml.Name]bool, len(se.Attr))
	for _, a := range se.Attr {
		if seen[a.Name] {
			return nil, malformed(fmt.Errorf("attribut %q dupliqué", a.Name.Local))
		}
		seen[a.Name] = true
		if len(a.Value) > lim.MaxAttrLen {
			return nil, ErrAttrTooLong
		}
		switch {
		case a.Name.Space == "xmlns" && a.Name.Local == "vault":
			if a.Value != VaultNS {
				return nil, fmt.Errorf("%w: préfixe vault lié à %q", ErrNamespace, a.Value)
			}
		case a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns"):
			return nil, fmt.Errorf("%w: déclaration xmlns", ErrNamespace)
		case a.Name.Space == VaultNS:
			if err := n.setVault(a.Name.Local, a.Value); err != nil {
				return nil, err
			}
		case a.Name.Space != "":
			return nil, fmt.Errorf("%w: attribut %q", ErrNamespace, a.Name.Local)
		default:
			n.Attrs = append(n.Attrs, Attr{a.Name.Local, a.Value})
		}
	}
	sort.Slice(n.Attrs, func(i, j int) bool { return n.Attrs[i].Name < n.Attrs[j].Name })
	return n, nil
}

func (n *Node) setVault(name, value string) error {
	switch name {
	case "id":
		if !isUUID(value) {
			return vaultErr("id")
		}
		n.ID = value
	case "origin":
		o := Origin(value)
		if o != OriginPublic && o != OriginSecure {
			return vaultErr("origin")
		}
		n.Origin = o
	case "refs":
		refs, err := parseRefs(value)
		if err != nil {
			return err
		}
		n.Refs = refs
	case "retained":
		switch value {
		case "true":
			n.Retained = true
		case "false":
			n.Retained = false
		default:
			return vaultErr("retained")
		}
	default:
		return vaultErr("attribut inconnu %q", name)
	}
	return nil
}

// parseRefs lit « nom=uuid nom=uuid », noms distincts et triés.
func parseRefs(v string) ([]Ref, error) {
	var refs []Ref
	for _, f := range strings.Fields(v) {
		name, id, ok := strings.Cut(f, "=")
		if !ok || !validName(name) || !isUUID(id) {
			return nil, vaultErr("refs")
		}
		if len(refs) > 0 && refs[len(refs)-1].Name >= name {
			return nil, vaultErr("refs : noms non triés ou dupliqués")
		}
		refs = append(refs, Ref{Name: name, ID: id})
	}
	if len(refs) == 0 {
		return nil, vaultErr("refs vide")
	}
	return refs, nil
}
