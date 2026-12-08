package drawio

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/xmlvault/xmlvault/internal/domain"
)

// publicFile est le diagramme fourni pour le niveau public : deux boîtes.
const publicFile = `<mxfile host="app.diagrams.net">
  <diagram name="Page-1" id="iomGXLbeo020utCNl-Ji">
    <mxGraphModel dx="1489" dy="902" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="850" pageHeight="1100" math="0" shadow="0">
      <root>
        <mxCell id="0" />
        <mxCell id="1" parent="0" />
        <mxCell id="yKmEDTVWC7OZwN0PTORi-1" parent="1" style="rounded=0;whiteSpace=wrap;html=1;" value="" vertex="1">
          <mxGeometry height="120" width="320" x="160" y="120" as="geometry" />
        </mxCell>
        <mxCell id="p3ymcWM7LKRl5QojR9M_-1" parent="1" style="rounded=0;whiteSpace=wrap;html=1;" value="" vertex="1">
          <mxGeometry height="120" width="320" x="160" y="280" as="geometry" />
        </mxCell>
      </root>
    </mxGraphModel>
  </diagram>
</mxfile>
`

// richFile : groupe, cellule à propriétés (<object>), flèche, libellé multiligne.
const richFile = `<mxfile host="Electron" modified="2026-11-17T10:00:00.000Z" agent="x" version="24.0.0">
  <diagram name="P" id="page1">
    <mxGraphModel dx="10" dy="20" grid="1">
      <root>
        <mxCell id="0"/>
        <mxCell id="1" parent="0"/>
        <mxCell id="g" value="" style="group" vertex="1" connectable="0" parent="1">
          <mxGeometry x="10" y="10" width="200" height="100" as="geometry"/>
        </mxCell>
        <mxCell id="a" value="ligne 1&#xa;&quot;ligne 2&quot; &lt;b&gt;" style="rounded=1;" vertex="1" parent="g">
          <mxGeometry width="80" height="40" as="geometry"/>
        </mxCell>
        <object label="B" id="b" lien="https://exemple.test/?a=1&amp;b=2">
          <mxCell style="ellipse;" vertex="1" parent="1">
            <mxGeometry x="300" y="10" width="80" height="80" as="geometry"/>
          </mxCell>
        </object>
        <mxCell id="e" style="edgeStyle=orthogonalEdgeStyle;" edge="1" parent="1" source="a" target="b">
          <mxGeometry relative="1" as="geometry">
            <Array as="points"><mxPoint x="150" y="50"/></Array>
          </mxGeometry>
        </mxCell>
      </root>
    </mxGraphModel>
  </diagram>
</mxfile>`

func lim() domain.Limits { return Limits(domain.DefaultLimits()) }

func decode(t *testing.T, s string) *domain.Document {
	t.Helper()
	d, err := Decode([]byte(s), lim())
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	return d
}

func canon(t *testing.T, d *domain.Document) string {
	t.Helper()
	b, err := domain.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func find(n *domain.Node, drawioID string) *domain.Node {
	if n.Attr("id") == drawioID && isCellName(n.Name) {
		return n
	}
	for _, c := range n.Children {
		if f := find(c, drawioID); f != nil {
			return f
		}
	}
	return nil
}

func TestDecodeStructure(t *testing.T) {
	d := decode(t, publicFile)
	page := d.Root.Children[0]
	model := page.Children[0]
	if model.Attr("dx") != "" || model.Attr("dy") != "" || model.Attr("grid") != "1" {
		t.Fatalf("attributs du modèle : %+v", model.Attrs)
	}
	if len(d.Root.Attrs) != 0 {
		t.Fatal("les attributs de <mxfile> sont ignorés")
	}
	root := model.Children[0]
	c0 := root.Children[0]
	if len(root.Children) != 1 || c0.Attr("id") != "0" || len(c0.Children) != 1 {
		t.Fatal("la cellule 1 doit être imbriquée dans la cellule 0")
	}
	layer := c0.Children[0]
	if len(layer.Children) != 2 || layer.Children[0].Attr("id") != "yKmEDTVWC7OZwN0PTORi-1" {
		t.Fatal("les boîtes doivent être imbriquées dans le calque 1")
	}
	box := layer.Children[0]
	if box.Attr("parent") != "" || !strings.Contains(box.Attr(InnerAttr), `<mxGeometry as="geometry" height="120"`) {
		t.Fatalf("cellule : %+v", box.Attrs)
	}
}

func TestDecodeIsStableAndIgnoresViewData(t *testing.T) {
	a := canon(t, decode(t, publicFile))
	moved := strings.Replace(publicFile, `dx="1489" dy="902"`, `dx="0" dy="5"`, 1)
	moved = strings.Replace(moved, `host="app.diagrams.net"`, `host="Electron" modified="demain"`, 1)
	if b := canon(t, decode(t, moved)); a != b {
		t.Fatal("défilement et horodatage ne doivent rien changer")
	}
}

func TestRoundTrip(t *testing.T) {
	for name, in := range map[string]string{"public": publicFile, "rich": richFile} {
		d := decode(t, in)
		out, err := Encode(d)
		if err != nil {
			t.Fatalf("%s: Encode: %v", name, err)
		}
		if strings.Contains(string(out), "vault") || !strings.Contains(string(out), `compressed="false"`) {
			t.Fatalf("%s: sortie : %s", name, out)
		}
		if canon(t, decode(t, string(out))) != canon(t, d) {
			t.Fatalf("%s: aller-retour différent :\n%s", name, out)
		}
		// forme interne relue avec le parseur du domaine (versionnée dans git)
		if _, err := domain.Parse(strings.NewReader(canon(t, d)), lim()); err != nil {
			t.Fatalf("%s: forme interne illisible : %v", name, err)
		}
	}
}

func TestRefsAndWrapper(t *testing.T) {
	d := decode(t, richFile)
	e, a, b := find(d.Root, "e"), find(d.Root, "a"), find(d.Root, "b")
	if len(e.Refs) != 2 || e.Refs[0] != (domain.Ref{Name: "source", ID: a.ID}) || e.Refs[1] != (domain.Ref{Name: "target", ID: b.ID}) {
		t.Fatalf("références : %+v", e.Refs)
	}
	if e.Attr("source") != "" || b.Name != "object" || b.Attr("lien") != "https://exemple.test/?a=1&b=2" {
		t.Fatal("attributs de cellule")
	}
	if find(d.Root, "g").Children[0] != a {
		t.Fatal("a doit être dans le groupe g")
	}
	out, _ := Encode(d)
	for _, want := range []string{`<object id="b" label="B"`, `<mxCell parent="1" style="ellipse;" vertex="1">`, `parent="1" source="a"`, `target="b"`, `value="ligne 1&#xA;&#34;ligne 2&#34; &lt;b&gt;"`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("sortie sans %q :\n%s", want, out)
		}
	}
}

func TestDanglingReferenceIsDropped(t *testing.T) {
	in := strings.Replace(richFile, `target="b"`, `target="disparu"`, 1)
	e := find(decode(t, in).Root, "e")
	if len(e.Refs) != 1 || e.Refs[0].Name != "source" {
		t.Fatalf("%+v", e.Refs)
	}
}

func TestCompressedPage(t *testing.T) {
	start := strings.Index(publicFile, "<mxGraphModel")
	end := strings.Index(publicFile, "</mxGraphModel>") + len("</mxGraphModel>")
	var z bytes.Buffer
	w, _ := flate.NewWriter(&z, flate.BestCompression)
	w.Write([]byte(url.PathEscape(publicFile[start:end])))
	w.Close()
	compressed := publicFile[:start] + base64.StdEncoding.EncodeToString(z.Bytes()) + publicFile[end:]
	if canon(t, decode(t, compressed)) != canon(t, decode(t, publicFile)) {
		t.Fatal("page compressée mal décodée")
	}
}

func TestDecodeRejects(t *testing.T) {
	cases := map[string]string{
		"racine":          `<diagramme/>`,
		"page sans id":    `<mxfile><diagram name="x"/></mxfile>`,
		"élément inconnu": `<mxfile><autre/></mxfile>`,
		"cellule sans id": strings.Replace(publicFile, `<mxCell id="0" />`, `<mxCell />`, 1),
		"id dupliqué":     strings.Replace(publicFile, `p3ymcWM7LKRl5QojR9M_-1`, `yKmEDTVWC7OZwN0PTORi-1`, 1),
		"parent inconnu":  strings.Replace(publicFile, `id="1" parent="0"`, `id="1" parent="zz"`, 1),
		"cycle":           strings.Replace(publicFile, `id="1" parent="0"`, `id="1" parent="1"`, 1),
		"réservé":         strings.Replace(publicFile, `<mxCell id="0" />`, `<mxCell id="0" _inner="x" />`, 1),
		"cellule cachée":  strings.Replace(publicFile, `as="geometry" />`, `as="geometry"><mxCell id="z" parent="1"/></mxGeometry>`, 1),
		"objet vide":      strings.Replace(richFile, `<object label="B" id="b"`, `<object label="B" id="b2"/><object id="b"`, 1),
	}
	for name, in := range cases {
		_, err := Decode([]byte(in), lim())
		if !errors.Is(err, ErrFormat) {
			t.Errorf("%s : %v", name, err)
		}
		var fe *FormatError
		if errors.As(err, &fe) && strings.Contains(fe.SafeReason(), "yKm") {
			t.Errorf("%s : le motif ne doit pas citer le fichier", name)
		}
	}
	if _, err := Decode([]byte(`<!DOCTYPE x><mxfile/>`), lim()); !errors.Is(err, domain.ErrDTD) {
		t.Errorf("DTD : %v", err)
	}
}

// Le contenu propre d'une cellule interne est relu : on ne peut pas y cacher
// une cellule ni casser le fichier produit.
func TestEncodeChecksInner(t *testing.T) {
	for _, inner := range []string{
		`<mxGeometry as="geometry"/><mxCell id="cachée" parent="1"/>`,
		`<mxGeometry`,
	} {
		d := decode(t, publicFile)
		box := find(d.Root, "yKmEDTVWC7OZwN0PTORi-1")
		for i, a := range box.Attrs {
			if a.Name == InnerAttr {
				box.Attrs[i].Value = inner
			}
		}
		if _, err := Encode(d); !errors.Is(err, ErrFormat) {
			t.Errorf("%q : %v", inner, err)
		}
	}
}

func TestEmptyPage(t *testing.T) {
	d := decode(t, `<mxfile><diagram id="vide" name="Page-2"/></mxfile>`)
	out, err := Encode(d)
	if err != nil || !strings.Contains(string(out), `<diagram id="vide" name="Page-2" />`) {
		t.Fatalf("%v %s", err, out)
	}
}

func TestValidator(t *testing.T) {
	v := Validator{Limits: lim()}
	d := decode(t, richFile)
	if err := v.Validate([]byte(canon(t, d))); err != nil {
		t.Fatal(err)
	}
	// id qui n'est pas celui dérivé du fichier (fusion manuelle, par exemple)
	find(d.Root, "a").ID = "00000000-0000-0000-0000-000000000001"
	if err := v.Validate([]byte(canon(t, d))); !errors.Is(err, ErrFormat) {
		t.Fatalf("id non dérivé : %v", err)
	}
	// référence vers une cellule absente
	d = decode(t, richFile)
	find(d.Root, "e").Refs[1].ID = "00000000-0000-0000-0000-000000000002"
	if err := v.Validate([]byte(canon(t, d))); !errors.Is(err, ErrFormat) {
		t.Fatalf("référence pendante : %v", err)
	}
	// le schéma suivant est appliqué
	boom := errors.New("xsd")
	v.Next = validatorFunc(func([]byte) error { return boom })
	if err := v.Validate([]byte(canon(t, decode(t, richFile)))); err != boom {
		t.Fatalf("%v", err)
	}
}

type validatorFunc func([]byte) error

func (f validatorFunc) Validate(b []byte) error { return f(b) }
