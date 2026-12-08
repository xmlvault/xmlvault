package domain

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	d1 := mustParse(t, validDoc)
	out1, err := Marshal(d1)
	if err != nil {
		t.Fatal(err)
	}
	d2 := mustParse(t, string(out1))
	if !reflect.DeepEqual(d1, d2) {
		t.Fatalf("arbres différents\n%s", out1)
	}
	out2, err := Marshal(d2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out1, out2) {
		t.Fatalf("sortie non déterministe:\n%s\n---\n%s", out1, out2)
	}
}

func TestMarshalDeterministicAttrOrder(t *testing.T) {
	a := mustParse(t, `<a z="1" b="2" c="3"/>`)
	b := mustParse(t, `<a c="3" z="1" b="2"/>`)
	oa, _ := Marshal(a)
	ob, _ := Marshal(b)
	if !bytes.Equal(oa, ob) {
		t.Fatalf("%s != %s", oa, ob)
	}
}

func TestMarshalDeclaresNamespaceOnlyWhenNeeded(t *testing.T) {
	plain, _ := Marshal(mustParse(t, `<a/>`))
	if strings.Contains(string(plain), "xmlns:vault") {
		t.Fatalf("namespace inutile: %s", plain)
	}
	with, _ := Marshal(mustParse(t, validDoc))
	if !strings.Contains(string(with), `xmlns:vault="urn:xmlvault:1"`) {
		t.Fatalf("namespace manquant: %s", with)
	}
}

func TestMarshalEscapes(t *testing.T) {
	root := &Node{Name: "a", Attrs: []Attr{{"q", `x"<&>`}}, Text: "1 < 2 & 3"}
	out, err := Marshal(&Document{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	d := mustParse(t, string(out))
	if d.Root.Text != "1 < 2 & 3" || d.Root.Attr("q") != `x"<&>` {
		t.Fatalf("échappement: %s", out)
	}
}

func TestMarshalRejectsInvalidComment(t *testing.T) {
	root := &Node{Name: "a", Comments: []string{"a--b"}}
	if _, err := Marshal(&Document{Root: root}); err == nil {
		t.Fatal("erreur attendue")
	}
}

func TestMarshalRejectsInvalidModel(t *testing.T) {
	if _, err := Marshal(&Document{Root: &Node{Name: "a", ID: "xx"}}); err == nil {
		t.Fatal("ID invalide accepté")
	}
	if _, err := Marshal(&Document{Root: &Node{Name: "a", Origin: "x"}}); err == nil {
		t.Fatal("origin invalide accepté")
	}
	if _, err := Marshal(&Document{}); err == nil {
		t.Fatal("racine nil acceptée")
	}
}

func TestRetainedRoundTrip(t *testing.T) {
	d := mustParse(t, `<a xmlns:vault="urn:xmlvault:1"><b vault:retained="true"><!-- conservé : utilisé par un niveau supérieur --></b></a>`)
	out, _ := Marshal(d)
	d2 := mustParse(t, string(out))
	if !d2.Root.Children[0].Retained || len(d2.Root.Children[0].Comments) != 1 {
		t.Fatalf("%s", out)
	}
}
