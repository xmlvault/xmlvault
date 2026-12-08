package domain

import (
	"errors"
	"strings"
	"testing"
)

const validDoc = `<?xml version="1.0" encoding="UTF-8"?>
<catalog xmlns:vault="urn:xmlvault:1" vault:id="3f2b8c1e-5d4a-4b7e-9c11-0a1b2c3d4e5f" vault:origin="public">
  <!-- note -->
  <item vault:id="11111111-2222-3333-4444-555555555555" vault:origin="secure" sku="A1">
    <name>Café &amp; crème</name>
  </item>
</catalog>`

func mustParse(t *testing.T, s string) *Document {
	t.Helper()
	d, err := Parse(strings.NewReader(s), DefaultLimits())
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return d
}

func TestParseValid(t *testing.T) {
	d := mustParse(t, validDoc)
	r := d.Root
	if r.Name != "catalog" || r.Origin != OriginPublic || r.ID != "3f2b8c1e-5d4a-4b7e-9c11-0a1b2c3d4e5f" {
		t.Fatalf("root inattendue: %+v", r)
	}
	if len(r.Comments) != 1 || r.Comments[0] != " note " {
		t.Fatalf("commentaires: %#v", r.Comments)
	}
	if len(r.Children) != 1 {
		t.Fatalf("enfants: %d", len(r.Children))
	}
	it := r.Children[0]
	if it.Origin != OriginSecure || it.Attr("sku") != "A1" {
		t.Fatalf("item: %+v", it)
	}
	if got := it.Children[0].Text; got != "Café & crème" {
		t.Fatalf("texte: %q", got)
	}
}

func TestParseWithoutVaultAttrs(t *testing.T) {
	d := mustParse(t, `<a><b>x</b></a>`)
	if d.Root.ID != "" || d.Root.Origin != "" {
		t.Fatalf("attributs vault inattendus: %+v", d.Root)
	}
}

func TestParseRetained(t *testing.T) {
	d := mustParse(t, `<a xmlns:vault="urn:xmlvault:1" vault:retained="true"/>`)
	if !d.Root.Retained {
		t.Fatal("retained attendu")
	}
}

func TestParseRejects(t *testing.T) {
	cases := []struct {
		name string
		xml  string
		want error
	}{
		{"vide", ``, ErrMalformed},
		{"mal formé", `<a><b></a>`, ErrMalformed},
		{"texte hors racine", `<a/>junk`, ErrMalformed},
		{"deux racines", `<a/><b/>`, ErrMalformed},
		{"doctype", `<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>`, ErrDTD},
		{"xxe", `<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>`, ErrDTD},
		{"billion laughs", `<!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><l>&b;</l>`, ErrDTD},
		{"entité inconnue", `<a>&foo;</a>`, ErrMalformed},
		{"encodage non UTF-8", `<?xml version="1.0" encoding="ISO-8859-1"?><a/>`, ErrMalformed},
		{"id invalide", `<a xmlns:vault="urn:xmlvault:1" vault:id="pas-un-uuid"/>`, ErrInvalidVaultAttr},
		{"origin invalide", `<a xmlns:vault="urn:xmlvault:1" vault:origin="top"/>`, ErrInvalidVaultAttr},
		{"retained invalide", `<a xmlns:vault="urn:xmlvault:1" vault:retained="oui"/>`, ErrInvalidVaultAttr},
		{"attribut vault inconnu", `<a xmlns:vault="urn:xmlvault:1" vault:foo="1"/>`, ErrInvalidVaultAttr},
		{"autre namespace", `<a xmlns="urn:autre"/>`, ErrNamespace},
		{"autre préfixe", `<a xmlns:x="urn:autre" x:y="1"/>`, ErrNamespace},
		{"élément vault", `<a xmlns:vault="urn:xmlvault:1"><vault:x/></a>`, ErrNamespace},
		{"contenu mixte", `<a>texte<b/></a>`, ErrMixedContent},
		{"attribut dupliqué", `<a x="1" x="2"/>`, ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(c.xml), DefaultLimits())
			if !errors.Is(err, c.want) {
				t.Fatalf("erreur = %v, attendu %v", err, c.want)
			}
		})
	}
}

func TestParseLimits(t *testing.T) {
	t.Run("taille", func(t *testing.T) {
		l := DefaultLimits()
		l.MaxBytes = 10
		_, err := Parse(strings.NewReader(`<a>0123456789</a>`), l)
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("taille exacte acceptée", func(t *testing.T) {
		l := DefaultLimits()
		l.MaxBytes = int64(len(`<a/>`))
		if _, err := Parse(strings.NewReader(`<a/>`), l); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("profondeur", func(t *testing.T) {
		l := DefaultLimits()
		l.MaxDepth = 5
		s := strings.Repeat("<a>", 6) + strings.Repeat("</a>", 6)
		_, err := Parse(strings.NewReader(s), l)
		if !errors.Is(err, ErrTooDeep) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("profondeur énorme sans débordement", func(t *testing.T) {
		s := strings.Repeat("<a>", 100000)
		_, err := Parse(strings.NewReader(s), DefaultLimits())
		if !errors.Is(err, ErrTooDeep) && !errors.Is(err, ErrTooLarge) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("nombre de nœuds", func(t *testing.T) {
		l := DefaultLimits()
		l.MaxNodes = 3
		_, err := Parse(strings.NewReader(`<a><b/><b/><b/></a>`), l)
		if !errors.Is(err, ErrTooManyNodes) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("attribut trop long", func(t *testing.T) {
		l := DefaultLimits()
		l.MaxAttrLen = 4
		_, err := Parse(strings.NewReader(`<a x="12345"/>`), l)
		if !errors.Is(err, ErrAttrTooLong) {
			t.Fatalf("err = %v", err)
		}
	})
}
