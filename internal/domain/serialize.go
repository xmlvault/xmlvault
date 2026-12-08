package domain

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"sort"
	"strings"
	"unicode"
)

const indentUnit = "  "

// Marshal sérialise le document de façon déterministe : déclaration XML,
// indentation de 2 espaces, attributs vault:* d'abord puis les autres triés.
// Le préfixe vault n'est déclaré (sur la racine) que s'il est utilisé.
func Marshal(d *Document) ([]byte, error) {
	if d == nil || d.Root == nil {
		return nil, fmt.Errorf("%w: document sans racine", ErrInvalidModel)
	}
	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	if err := writeNode(&buf, d.Root, 0, usesVault(d.Root)); err != nil {
		return nil, err
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

func usesVault(n *Node) bool {
	if n.ID != "" || n.Origin != "" || n.Retained || len(n.Refs) > 0 {
		return true
	}
	for _, c := range n.Children {
		if usesVault(c) {
			return true
		}
	}
	return false
}

func validName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case unicode.IsLetter(r) || r == '_':
		case i > 0 && (unicode.IsDigit(r) || r == '-' || r == '.'):
		default:
			return false
		}
	}
	return true
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func writeNode(b *bytes.Buffer, n *Node, depth int, declareNS bool) error {
	if n == nil || !validName(n.Name) || strings.HasPrefix(strings.ToLower(n.Name), "xml") {
		return fmt.Errorf("%w: nom d'élément", ErrInvalidModel)
	}
	if n.ID != "" && !isUUID(n.ID) {
		return fmt.Errorf("%w: id %q", ErrInvalidModel, n.ID)
	}
	if !n.Origin.Valid() {
		return fmt.Errorf("%w: origin %q", ErrInvalidModel, n.Origin)
	}
	pad := strings.Repeat(indentUnit, depth)
	b.WriteString(pad + "<" + n.Name)
	if declareNS {
		b.WriteString(` xmlns:vault="` + VaultNS + `"`)
	}
	if n.ID != "" {
		b.WriteString(` vault:id="` + n.ID + `"`)
	}
	if n.Origin != "" {
		b.WriteString(` vault:origin="` + string(n.Origin) + `"`)
	}
	if n.Retained {
		b.WriteString(` vault:retained="true"`)
	}
	if len(n.Refs) > 0 {
		refs := make([]string, len(n.Refs))
		for i, r := range n.Refs {
			if !validName(r.Name) || !isUUID(r.ID) || (i > 0 && n.Refs[i-1].Name >= r.Name) {
				return fmt.Errorf("%w: refs", ErrInvalidModel)
			}
			refs[i] = r.Name + "=" + r.ID
		}
		b.WriteString(` vault:refs="` + strings.Join(refs, " ") + `"`)
	}
	attrs := append([]Attr(nil), n.Attrs...)
	sort.Slice(attrs, func(i, j int) bool { return attrs[i].Name < attrs[j].Name })
	for i, a := range attrs {
		if !validName(a.Name) || strings.HasPrefix(strings.ToLower(a.Name), "xml") || (i > 0 && attrs[i-1].Name == a.Name) {
			return fmt.Errorf("%w: attribut %q", ErrInvalidModel, a.Name)
		}
		b.WriteString(" " + a.Name + `="` + esc(a.Value) + `"`)
	}

	switch {
	case len(n.Children) == 0 && len(n.Comments) == 0 && n.Text == "":
		b.WriteString("/>")
		return nil
	case len(n.Children) == 0 && len(n.Comments) == 0:
		b.WriteString(">" + esc(n.Text) + "</" + n.Name + ">")
		return nil
	}
	if n.Text != "" && len(n.Children) > 0 {
		return fmt.Errorf("%w: contenu mixte", ErrInvalidModel)
	}
	b.WriteString(">\n")
	for _, c := range n.Comments {
		if strings.Contains(c, "--") || strings.HasSuffix(c, "-") {
			return fmt.Errorf("%w: commentaire", ErrInvalidModel)
		}
		b.WriteString(pad + indentUnit + "<!--" + c + "-->\n")
	}
	if n.Text != "" {
		b.WriteString(pad + indentUnit + esc(n.Text) + "\n")
	}
	for _, c := range n.Children {
		if err := writeNode(b, c, depth+1, false); err != nil {
			return err
		}
		b.WriteByte('\n')
	}
	b.WriteString(pad + "</" + n.Name + ">")
	return nil
}
