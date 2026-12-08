package xsd

import (
	"errors"
	"github.com/xmlvault/xmlvault/internal/domain"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const testXSD = `<?xml version="1.0" encoding="UTF-8"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
           xmlns:vault="urn:xmlvault:1"
           elementFormDefault="unqualified">
  <xs:import namespace="urn:xmlvault:1" schemaLocation="vault.xsd"/>
  <xs:element name="catalog">
    <xs:complexType>
      <xs:sequence>
        <xs:element name="item" maxOccurs="unbounded" minOccurs="0">
          <xs:complexType>
            <xs:sequence><xs:element name="name" type="xs:string"/></xs:sequence>
            <xs:attribute name="sku" type="xs:string" use="required"/>
            <xs:attribute ref="vault:id" use="optional"/>
            <xs:attribute ref="vault:origin" use="optional"/>
            <xs:attribute ref="vault:retained" use="optional"/>
          </xs:complexType>
        </xs:element>
      </xs:sequence>
      <xs:attribute ref="vault:id" use="optional"/>
      <xs:attribute ref="vault:origin" use="optional"/>
    </xs:complexType>
  </xs:element>
</xs:schema>`

const goodXML = `<catalog xmlns:vault="urn:xmlvault:1"><item sku="A" vault:origin="public"><name>x</name></item></catalog>`

func newV(t *testing.T) *Libxml2Validator {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "vault.xsd"), VaultXSD, 0o600); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(dir, "schema.xsd")
	if err := os.WriteFile(main, []byte(testXSD), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := NewLibxml2ValidatorFile(main)
	if err != nil {
		t.Fatalf("NewLibxml2ValidatorFile: %v", err)
	}
	t.Cleanup(v.Close)
	return v
}

func TestValidatorAccepts(t *testing.T) {
	if err := newV(t).Validate([]byte(goodXML)); err != nil {
		t.Fatal(err)
	}
}

func TestValidatorRejects(t *testing.T) {
	v := newV(t)
	cases := map[string]string{
		"attribut requis manquant": `<catalog><item><name>x</name></item></catalog>`,
		"élément inconnu":          `<catalog><bogus/></catalog>`,
		"origin invalide":          `<catalog xmlns:vault="urn:xmlvault:1"><item sku="A" vault:origin="top"><name>x</name></item></catalog>`,
		"mal formé":                `<catalog><item></catalog>`,
		"vide":                     ``,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			err := v.Validate([]byte(doc))
			if err == nil {
				t.Fatal("rejet attendu")
			}
			var ve *ValidationError
			if !errors.As(err, &ve) || len(ve.Messages) == 0 {
				t.Fatalf("ValidationError attendue, obtenu %T %v", err, err)
			}
		})
	}
}

func TestValidatorRejectsXXEAndDTD(t *testing.T) {
	doc := `<!DOCTYPE catalog [<!ENTITY x SYSTEM "file:///etc/passwd">]><catalog>&x;</catalog>`
	err := newV(t).Validate([]byte(doc))
	if err == nil {
		t.Fatal("rejet attendu")
	}
	if strings.Contains(err.Error(), "root:") {
		t.Fatal("fuite de contenu de fichier")
	}
}

func TestInvalidSchema(t *testing.T) {
	if _, err := NewLibxml2Validator([]byte(`<not-a-schema/>`)); err == nil {
		t.Fatal("erreur attendue")
	}
	if _, err := NewLibxml2ValidatorFile(filepath.Join(t.TempDir(), "absent.xsd")); err == nil {
		t.Fatal("erreur attendue pour fichier absent")
	}
}

func TestSelfContainedSchema(t *testing.T) {
	v, err := NewLibxml2Validator([]byte(`<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="a" type="xs:string"/></xs:schema>`))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if err := v.Validate([]byte(`<a>x</a>`)); err != nil {
		t.Fatal(err)
	}
	if err := v.Validate([]byte(`<b/>`)); err == nil {
		t.Fatal("rejet attendu")
	}
}

func TestValidatorConcurrent(t *testing.T) {
	v := newV(t)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := v.Validate([]byte(goodXML)); err != nil {
				t.Error(err)
			}
			if err := v.Validate([]byte(`<catalog><bogus/></catalog>`)); err == nil {
				t.Error("rejet attendu")
			}
		}(i)
	}
	wg.Wait()
}

func TestFakeValidator(t *testing.T) {
	var v Validator = &Fake{}
	if err := v.Validate([]byte("<a/>")); err != nil {
		t.Fatal(err)
	}
	v = &Fake{Err: &ValidationError{Messages: []string{"boom"}}}
	if err := v.Validate([]byte("<a/>")); err == nil {
		t.Fatal("erreur attendue")
	}
}

// Chaîne complète : Parse durci → Marshal → validation XSD.
func TestParseMarshalValidate(t *testing.T) {
	v := newV(t)
	run := func(src string) error {
		d, err := domain.Parse(strings.NewReader(src), domain.DefaultLimits())
		if err != nil {
			return err
		}
		out, err := domain.Marshal(d)
		if err != nil {
			return err
		}
		return v.Validate(out)
	}
	if err := run(goodXML); err != nil {
		t.Fatalf("document valide rejeté: %v", err)
	}
	if err := run(`<catalog><item><name>x</name></item></catalog>`); err == nil {
		t.Fatal("document non conforme accepté")
	}
	if err := run(`<!DOCTYPE catalog [<!ENTITY x "y">]><catalog/>`); !errors.Is(err, domain.ErrDTD) {
		t.Fatalf("DTD non rejetée: %v", err)
	}
}
