// Package xsd définit l'interface de validation XSD et son implémentation
// libxml2 (cgo). Le reste du code ne dépend que de Validator.
package xsd

import (
	_ "embed"
	"errors"
	"strings"
	"sync"

	xsdvalidate "github.com/terminalstatic/go-xsd-validate"
)

// VaultXSD déclare vault:id, vault:origin et vault:retained. Un schéma métier
// l'importe (xs:import namespace="urn:xmlvault:1" schemaLocation="vault.xsd").
//
//go:embed vault.xsd
var VaultXSD []byte

// Validator valide un document XML sérialisé. Les implémentations doivent
// être sûres en concurrence. L'entrée attendue est la sortie de
// domain.Marshal, donc déjà durcie par domain.Parse.
type Validator interface {
	Validate(doc []byte) error
}

// ValidationError regroupe les messages de non-conformité.
type ValidationError struct {
	Messages []string
}

func (e *ValidationError) Error() string {
	return "xsd: " + strings.Join(e.Messages, "; ")
}

var (
	initOnce sync.Once
	initErr  error
)

func initLibxml2() error {
	initOnce.Do(func() { initErr = xsdvalidate.Init() })
	return initErr
}

// Libxml2Validator valide via un schéma compilé une seule fois.
type Libxml2Validator struct {
	h *xsdvalidate.XsdHandler
}

// NewLibxml2Validator compile un schéma autonome (sans import relatif).
func NewLibxml2Validator(xsd []byte) (*Libxml2Validator, error) {
	if err := initLibxml2(); err != nil {
		return nil, err
	}
	h, err := xsdvalidate.NewXsdHandlerMem(xsd, xsdvalidate.ParsErrDefault)
	if err != nil {
		return nil, err
	}
	return &Libxml2Validator{h: h}, nil
}

// NewLibxml2ValidatorFile compile un schéma sur disque ; ses xs:import
// relatifs (par exemple vault.xsd) sont résolus depuis son dossier.
func NewLibxml2ValidatorFile(path string) (*Libxml2Validator, error) {
	if err := initLibxml2(); err != nil {
		return nil, err
	}
	h, err := xsdvalidate.NewXsdHandlerUrl(path, xsdvalidate.ParsErrDefault)
	if err != nil {
		return nil, err
	}
	return &Libxml2Validator{h: h}, nil
}

// Validate retourne nil, ou un *ValidationError.
func (v *Libxml2Validator) Validate(doc []byte) error {
	err := v.h.ValidateMem(doc, xsdvalidate.ParsErrDefault)
	if err == nil {
		return nil
	}
	var ve xsdvalidate.ValidationError
	if errors.As(err, &ve) {
		msgs := make([]string, 0, len(ve.Errors))
		for _, e := range ve.Errors {
			msgs = append(msgs, strings.TrimSpace(e.Message))
		}
		return &ValidationError{Messages: msgs}
	}
	return &ValidationError{Messages: []string{strings.TrimSpace(err.Error())}}
}

// Close libère le schéma. Ne pas appeler pendant une validation.
func (v *Libxml2Validator) Close() { v.h.Free() }

// None est le Validator d'un format sans schéma XSD (draw.io : la structure
// est contrôlée par le traducteur). Il accepte tout document.
type None struct{}

// Validate accepte tout.
func (None) Validate([]byte) error { return nil }

// Fake est un Validator de test : il retourne Err à chaque appel.
type Fake struct {
	Err error
}

func (f *Fake) Validate([]byte) error { return f.Err }
