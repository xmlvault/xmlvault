// Package servicesecure est le service du niveau secure (rôle secure_user, et
// admin). Il ne reçoit que le dossier et la branche secure, et une vue
// réduite de l'état de synchronisation (sans le détail des conflits, réservé
// à l'admin).
package servicesecure

import (
	"errors"
	"time"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
	"github.com/xmlvault/xmlvault/internal/ingest"
	"github.com/xmlvault/xmlvault/internal/levelsvc"
	"github.com/xmlvault/xmlvault/internal/orchestrator"
	"github.com/xmlvault/xmlvault/internal/rbac"
	"github.com/xmlvault/xmlvault/internal/versions"
)

// StatusSource fournit l'état de synchronisation (orchestrator.Orchestrator).
type StatusSource interface {
	Status() orchestrator.Status
}

// Service : voir levelsvc.Service pour les opérations du dossier.
type Service struct {
	*levelsvc.Service
	sync StatusSource
}

// New refuse toute poignée qui ne serait pas celle du niveau secure.
func New(ing *ingest.Service, ver *versions.Service, sync StatusSource, log audit.Logger) (*Service, error) {
	if ing == nil || ver == nil || sync == nil || ing.Level() != domain.OriginSecure || ver.Branch() != gitbackend.BranchSecure {
		return nil, errors.New("servicesecure: dossier et branche secure requis")
	}
	s, err := levelsvc.New(ing, ver, levelsvc.Perms{Read: rbac.SecureRead, Write: rbac.SecureWrite}, "secure", log)
	if err != nil {
		return nil, err
	}
	return &Service{Service: s, sync: sync}, nil
}

// SyncView est l'état de synchronisation vu par un secure_user.
type SyncView struct {
	State            string // "idle", "conflict" ou "error"
	LastCheck        time.Time
	LastMergeAt      time.Time
	LastMergeCommit  string
	ConflictOpen     bool
	ConflictID       string
	ConflictOpenedAt time.Time
	ConflictPoints   int // nombre de nœuds en attente d'arbitrage
}

// SyncStatus retourne l'état de synchronisation : dernière fusion et conflit
// éventuel, sans le détail (réservé à l'admin) ni les messages d'erreur.
func (s *Service) SyncStatus(p rbac.Principal) (SyncView, error) {
	if err := rbac.Require(p, rbac.SyncRead); err != nil {
		return SyncView{}, err
	}
	st := s.sync.Status()
	v := SyncView{State: st.State, LastCheck: st.LastCheck}
	if st.LastMerge != nil {
		v.LastMergeAt, v.LastMergeCommit = st.LastMerge.At, st.LastMerge.Commit
	}
	if st.Conflict != nil {
		v.ConflictOpen, v.ConflictID, v.ConflictOpenedAt, v.ConflictPoints = true, st.Conflict.ID, st.Conflict.OpenedAt, len(st.Conflict.Items)
	}
	return v, nil
}
