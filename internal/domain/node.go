// Package domain contient le modèle de nœud XMLVault, le parseur durci et le
// sérialiseur déterministe. Il ne dépend ni de git, ni du système de fichiers.
package domain

import (
	"errors"
	"fmt"
)

// VaultNS est l'espace de noms des attributs de gestion du serveur (préfixe vault).
const VaultNS = "urn:xmlvault:1"

// Origin indique le niveau de visibilité qui a créé un nœud.
type Origin string

const (
	OriginPublic Origin = "public"
	OriginSecure Origin = "secure"
)

// Valid indique si l'origine est vide (non attribuée) ou connue.
func (o Origin) Valid() bool { return o == "" || o == OriginPublic || o == OriginSecure }

// Erreurs sentinelles, à tester avec errors.Is.
var (
	ErrMalformed        = errors.New("xml mal formé")
	ErrDTD              = errors.New("DTD, DOCTYPE et entités interdits")
	ErrTooLarge         = errors.New("document trop volumineux")
	ErrTooDeep          = errors.New("profondeur maximale dépassée")
	ErrTooManyNodes     = errors.New("nombre maximal de nœuds dépassé")
	ErrAttrTooLong      = errors.New("valeur d'attribut trop longue")
	ErrNamespace        = errors.New("espace de noms non supporté")
	ErrMixedContent     = errors.New("contenu mixte (texte et éléments) non supporté")
	ErrInvalidVaultAttr = errors.New("attribut vault:* invalide")
	ErrInvalidModel     = errors.New("modèle de nœud invalide")
)

// Attr est un attribut ordinaire (hors espace de noms vault).
type Attr struct {
	Name  string
	Value string
}

// Ref est une référence d'un nœud vers un autre nœud du document, par
// vault:id (par exemple l'extrémité d'une flèche draw.io). Name nomme le rôle
// de la référence (« source », « target »).
type Ref struct {
	Name string
	ID   string
}

// Node est un élément XML. Les attributs vault:* sont des champs typés : ils
// ne sont jamais présents dans Attrs.
//
// Limites du modèle (volontaires) : pas de contenu mixte ; le texte est
// rogné de ses espaces de bord ; les commentaires sont rattachés à leur
// élément parent, sans mémoriser leur position relative aux enfants.
type Node struct {
	Name     string
	ID       string // vault:id, UUID en minuscules, vide si non attribué
	Origin   Origin // vault:origin
	Retained bool   // vault:retained
	// Refs (vault:refs) : références vers d'autres nœuds, triées par nom.
	// Elles ne sont posées que par un format qui en a (draw.io) : la
	// normalisation XML ne laisse pas un client en forger.
	Refs     []Ref
	Attrs    []Attr // triés par nom
	Comments []string
	Children []*Node
	Text     string
}

// Attr retourne la valeur de l'attribut ordinaire name, ou "".
func (n *Node) Attr(name string) string {
	for _, a := range n.Attrs {
		if a.Name == name {
			return a.Value
		}
	}
	return ""
}

// Document est un arbre XML à racine unique.
type Document struct {
	Root *Node
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}

func vaultErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidVaultAttr, fmt.Sprintf(format, args...))
}
