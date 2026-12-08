// Package servicepublic est le service du niveau public (rôle user, et admin).
//
// Isolation par construction : il ne reçoit que le dossier et la branche
// public, et ne référence rien de l'autre niveau (vérifié par
// isolation_test.go). Il n'expose pas l'état de synchronisation : un
// utilisateur public ne doit rien pouvoir déduire de l'autre niveau.
package servicepublic

import (
	"errors"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
	"github.com/xmlvault/xmlvault/internal/ingest"
	"github.com/xmlvault/xmlvault/internal/levelsvc"
	"github.com/xmlvault/xmlvault/internal/rbac"
	"github.com/xmlvault/xmlvault/internal/versions"
)

// Service : voir levelsvc.Service pour les opérations.
type Service struct {
	*levelsvc.Service
}

// New refuse toute poignée qui ne serait pas celle du niveau public.
func New(ing *ingest.Service, ver *versions.Service, log audit.Logger) (*Service, error) {
	if ing == nil || ver == nil || ing.Level() != domain.OriginPublic || ver.Branch() != gitbackend.BranchPublic {
		return nil, errors.New("servicepublic: dossier et branche public requis")
	}
	s, err := levelsvc.New(ing, ver, levelsvc.Perms{Read: rbac.PublicRead, Write: rbac.PublicWrite}, "public", log)
	if err != nil {
		return nil, err
	}
	return &Service{s}, nil
}
