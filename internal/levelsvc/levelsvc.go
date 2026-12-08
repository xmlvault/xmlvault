// Package levelsvc implémente les opérations d'UN niveau de visibilité (un
// dossier surveillé et sa branche) : modifications en attente, commit,
// historique, diff, versions et restauration. Il ne connaît aucun niveau en
// particulier : servicepublic et servicesecure le construisent avec leurs
// seules poignées et leurs permissions.
//
// Chaque opération exige une permission (refus par défaut) ; un refus et une
// version inconnue donnent la même erreur, rbac.ErrNotFound.
package levelsvc

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
	"github.com/xmlvault/xmlvault/internal/ingest"
	"github.com/xmlvault/xmlvault/internal/rbac"
	"github.com/xmlvault/xmlvault/internal/versions"
)

// Perms : permissions de lecture et d'écriture du niveau.
type Perms struct {
	Read, Write rbac.Permission
}

// Service est lié à un dossier et à sa branche.
type Service struct {
	ing   *ingest.Service
	ver   *versions.Service
	perms Perms
	level string // nom du niveau dans l'audit
	log   audit.Logger
}

// New construit le service ; les vérifications de cohérence niveau/branche
// sont faites par l'appelant (servicepublic, servicesecure). Les actions
// (commit, étiquette, restauration) sont auditées sous le nom level.
func New(ing *ingest.Service, ver *versions.Service, perms Perms, level string, log audit.Logger) (*Service, error) {
	if ing == nil || ver == nil || perms.Read == "" || perms.Write == "" || level == "" {
		return nil, errors.New("levelsvc: configuration incomplète")
	}
	if log == nil {
		log = audit.Nop{}
	}
	return &Service{ing: ing, ver: ver, perms: perms, level: level, log: log}, nil
}

// record trace une action ; Detail ne contient que des identifiants et des
// compteurs, jamais de contenu XML ni de message de commit.
func (s *Service) record(p rbac.Principal, action, detail string) {
	s.log.Record(audit.Event{Actor: p.Username, Action: action, Level: s.level, IP: p.IP, Detail: detail})
}

func short(h string) string {
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

// hide ramène toute absence (version, étiquette) à rbac.ErrNotFound.
func hide(err error) error {
	if errors.Is(err, gitbackend.ErrNotFound) {
		return rbac.ErrNotFound
	}
	return err
}

// Pending retourne la modification en attente du dossier.
func (s *Service) Pending(p rbac.Principal) (ingest.Pending, error) {
	if err := rbac.Require(p, s.perms.Read); err != nil {
		return ingest.Pending{}, err
	}
	return s.ing.Pending(), nil
}

// Rescan relance l'ingestion du fichier (bouton « actualiser »).
func (s *Service) Rescan(ctx context.Context, p rbac.Principal) (ingest.Pending, error) {
	if err := rbac.Require(p, s.perms.Write); err != nil {
		return ingest.Pending{}, err
	}
	if _, err := s.ing.Ingest(ctx, true); err != nil {
		return ingest.Pending{}, err
	}
	return s.ing.Pending(), nil
}

// Commit valide la modification en attente au nom de la session.
func (s *Service) Commit(ctx context.Context, p rbac.Principal, expectedFileHash, message string) (gitbackend.CommitInfo, error) {
	if err := rbac.Require(p, s.perms.Write); err != nil {
		return gitbackend.CommitInfo{}, err
	}
	summary := domain.Summarize(s.ing.Pending().Changes)
	c, err := s.ing.Commit(ctx, ingest.CommitRequest{ExpectedFileHash: expectedFileHash, Message: message, Author: p.Identity()})
	if err == nil {
		s.record(p, audit.ActionCommit, fmt.Sprintf("commit %s (%s)", short(c.Hash), summary))
	}
	return c, err
}

// Log retourne l'historique, du plus récent au plus ancien.
func (s *Service) Log(ctx context.Context, p rbac.Principal, skip, limit int) ([]gitbackend.CommitInfo, error) {
	if err := rbac.Require(p, s.perms.Read); err != nil {
		return nil, err
	}
	cs, err := s.ver.Log(ctx, skip, limit)
	return cs, hide(err)
}

// Diff compare deux versions (hash ou étiquette) par nœud.
func (s *Service) Diff(ctx context.Context, p rbac.Principal, from, to string) ([]domain.Change, error) {
	if err := rbac.Require(p, s.perms.Read); err != nil {
		return nil, err
	}
	cs, err := s.ver.Diff(ctx, from, to)
	return cs, hide(err)
}

// Tags retourne les versions nommées.
func (s *Service) Tags(ctx context.Context, p rbac.Principal) ([]gitbackend.TagInfo, error) {
	if err := rbac.Require(p, s.perms.Read); err != nil {
		return nil, err
	}
	ts, err := s.ver.Tags(ctx)
	return ts, hide(err)
}

// CreateTag nomme une version.
func (s *Service) CreateTag(ctx context.Context, p rbac.Principal, name, version, message string) (gitbackend.TagInfo, error) {
	if err := rbac.Require(p, s.perms.Write); err != nil {
		return gitbackend.TagInfo{}, err
	}
	t, err := s.ver.CreateTag(ctx, name, version, message, p.Identity())
	if err == nil {
		s.record(p, audit.ActionTagCreated, fmt.Sprintf("version %s → %s", t.Name, short(t.Commit)))
	}
	return t, hide(err)
}

// Restore ramène le fichier à une version par un nouveau commit (l'historique
// n'est jamais réécrit). Au niveau secure, seuls les nœuds secure sont
// restaurés (règle du domaine).
func (s *Service) Restore(ctx context.Context, p rbac.Principal, version, message string, discardPending bool) (ingest.RestoreResult, error) {
	if err := rbac.Require(p, s.perms.Write); err != nil {
		return ingest.RestoreResult{}, err
	}
	hash, err := s.ver.Resolve(ctx, version)
	if err != nil {
		return ingest.RestoreResult{}, hide(err)
	}
	label := ""
	if !strings.EqualFold(hash, version) {
		label = version
	}
	r, err := s.ing.Restore(ctx, ingest.RestoreRequest{Version: hash, Label: label, Message: message, Author: p.Identity(), DiscardPending: discardPending})
	if err == nil {
		s.record(p, audit.ActionVersionRestored, fmt.Sprintf("version %s restaurée, commit %s, %d nœud(s) non rétabli(s)", short(hash), short(r.Commit.Hash), len(r.Skipped)))
	}
	return r, hide(err)
}

// File lit le fichier du dossier, pour l'ouvrir dans l'éditeur web.
func (s *Service) File(ctx context.Context, p rbac.Principal) (ingest.WorkingFile, error) {
	if err := rbac.Require(p, s.perms.Read); err != nil {
		return ingest.WorkingFile{}, err
	}
	return s.ing.ReadWorking(ctx)
}

// FileAt produit le fichier d'une version committée (hash ou étiquette),
// pour la consulter dans l'éditeur. Version inconnue : rbac.ErrNotFound.
func (s *Service) FileAt(ctx context.Context, p rbac.Principal, version string) (ingest.WorkingFile, error) {
	if err := rbac.Require(p, s.perms.Read); err != nil {
		return ingest.WorkingFile{}, err
	}
	d, _, err := s.ver.Document(ctx, version)
	if err != nil {
		return ingest.WorkingFile{}, hide(err)
	}
	return s.ing.Render(d)
}

// SaveFile enregistre le fichier depuis l'éditeur web, seulement s'il n'a pas
// changé depuis son ouverture (baseHash). Il reste ensuite à le valider
// (Commit), comme après un enregistrement dans le dossier.
func (s *Service) SaveFile(ctx context.Context, p rbac.Principal, baseHash string, data []byte) (ingest.WorkingFile, ingest.Pending, error) {
	if err := rbac.Require(p, s.perms.Write); err != nil {
		return ingest.WorkingFile{}, ingest.Pending{}, err
	}
	f, pend, err := s.ing.WriteWorking(ctx, baseHash, data)
	if err == nil {
		s.record(p, audit.ActionFileSaved, fmt.Sprintf("fichier %s → %s (%s)", short(baseHash), short(f.Hash), pend.Status))
	}
	return f, pend, err
}
