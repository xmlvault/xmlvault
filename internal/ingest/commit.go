package ingest

import (
	"context"
	"errors"
	"fmt"

	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
)

var (
	// ErrNothingToCommit : aucune modification en attente (ou restauration sans effet).
	ErrNothingToCommit = errors.New("rien à valider")
	// ErrStale : le fichier a changé depuis l'état que l'utilisateur a validé.
	ErrStale = errors.New("le fichier a changé depuis l'affichage")
	// ErrRejected : le fichier est invalide, rien n'est committable.
	ErrRejected = errors.New("fichier invalide")
	// ErrPendingChanges : des modifications non validées seraient perdues.
	ErrPendingChanges = errors.New("des modifications sont en attente")
)

// CommitRequest valide la modification en attente.
type CommitRequest struct {
	// ExpectedFileHash est le Pending.FileHash que l'utilisateur a vu : le
	// commit n'a lieu que si le fichier est encore dans cet état.
	ExpectedFileHash string
	Message          string
	Author           gitbackend.Identity // identité de la session web
}

// Commit valide en commit la modification en attente. Le contenu committé est
// la forme canonique de l'état normalisé ; le fichier local est ensuite
// remplacé par cette forme, sauf s'il a encore été modifié entre-temps.
func (s *Service) Commit(ctx context.Context, req CommitRequest) (gitbackend.CommitInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.ingestLocked(ctx, true); err != nil {
		return gitbackend.CommitInfo{}, err
	}
	st := s.state
	switch st.Status {
	case StatusRejected:
		return gitbackend.CommitInfo{}, ErrRejected
	case StatusClean:
		return gitbackend.CommitInfo{}, ErrNothingToCommit
	}
	if req.ExpectedFileHash != st.FileHash {
		return gitbackend.CommitInfo{}, ErrStale
	}
	canon, err := domain.Marshal(s.accNorm)
	if err == nil {
		err = s.cfg.Validator.Validate(canon)
	}
	if err != nil {
		return gitbackend.CommitInfo{}, fmt.Errorf("ingest: état non committable: %w", err)
	}
	info, err := s.cfg.Git.Commit(ctx, s.cfg.Branch, canon, st.BaseCommit, req.Message, req.Author)
	if err != nil {
		s.have = false // la branche a peut-être bougé : repartir de la référence
		return gitbackend.CommitInfo{}, err
	}
	s.afterCommit(ctx, info, st.FileHash, s.accNorm, false, !s.cfg.Codec.Canonical())
	s.notify(info)
	return info, nil
}

// RestoreRequest ramène le contenu à celui d'une version.
type RestoreRequest struct {
	Version string // hash du commit (la résolution d'une étiquette est faite par l'appelant)
	Label   string // nom affiché dans le message par défaut (étiquette)
	Message string // optionnel
	Author  gitbackend.Identity
	// DiscardPending autorise à abandonner les modifications non validées.
	DiscardPending bool
}

// RestoreResult est le résultat d'une restauration.
type RestoreResult struct {
	Commit gitbackend.CommitInfo
	// Skipped : nœuds secure de la version qui n'ont pas pu être rétablis
	// (dossier secure uniquement).
	Skipped []domain.Change
}

// Restore crée un nouveau commit qui ramène le fichier à l'état de la version
// demandée (l'historique n'est jamais réécrit). Dans le dossier secure, seuls
// les nœuds origin="secure" reviennent à leur état de la version.
func (s *Service) Restore(ctx context.Context, req RestoreRequest) (RestoreResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.ingestLocked(ctx, true); err != nil {
		return RestoreResult{}, err
	}
	st := s.state
	dirty := st.Status != StatusClean
	if dirty && !req.DiscardPending {
		return RestoreResult{}, ErrPendingChanges
	}

	headData, tip, err := s.cfg.Git.ReadFile(ctx, s.cfg.Branch)
	if err != nil {
		return RestoreResult{}, err
	}
	head, err := domain.Parse(bytesReader(headData), s.cfg.Limits)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("ingest: version courante illisible: %w", err)
	}
	targetData, err := s.cfg.Git.ReadFileAt(ctx, s.cfg.Branch, req.Version)
	if err != nil {
		return RestoreResult{}, err
	}
	target, err := domain.Parse(bytesReader(targetData), s.cfg.Limits)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("ingest: version illisible: %w", err)
	}

	result, skipped := target, []domain.Change(nil)
	if s.cfg.Level == domain.OriginSecure {
		if result, skipped, err = domain.RestoreSecure(target, head); err != nil {
			return RestoreResult{}, err
		}
		domain.DropDanglingRefs(result)
	}
	changes, err := domain.Diff(head, result)
	if err != nil {
		return RestoreResult{}, err
	}
	if len(changes) == 0 {
		return RestoreResult{}, ErrNothingToCommit
	}
	canon, err := domain.Marshal(result)
	if err == nil {
		err = s.cfg.Validator.Validate(canon)
	}
	if err != nil {
		return RestoreResult{}, fmt.Errorf("ingest: version non restaurable: %w", err)
	}

	msg := req.Message
	if msg == "" {
		label := req.Label
		if label == "" && len(req.Version) >= 8 {
			label = req.Version[:8]
		}
		msg = "Restauration de la version " + label
	}
	info, err := s.cfg.Git.Commit(ctx, s.cfg.Branch, canon, tip, msg, req.Author)
	if err != nil {
		s.have = false
		return RestoreResult{}, err
	}
	s.afterCommit(ctx, info, st.FileHash, result, dirty, false)
	s.notify(info)
	return RestoreResult{Commit: info, Skipped: skipped}, nil
}

// afterCommit aligne le fichier local et l'état sur le commit qui vient
// d'être fait. force : l'utilisateur a accepté d'abandonner son fichier.
// keep : le fichier (de hash expectedHash) représente déjà doc et n'est pas
// réécrit (format non canonique, voir Codec.Canonical).
func (s *Service) afterCommit(ctx context.Context, info gitbackend.CommitInfo, expectedHash string, doc *domain.Document, force, keep bool) {
	if keep {
		s.have, s.lastHash, s.seenCommit = true, expectedHash, info.Hash
		s.accCommit, s.accBase, s.accNorm = info.Hash, doc, doc
		s.setState(Pending{Level: s.cfg.Level, Status: StatusClean, BaseCommit: info.Hash, FileHash: expectedHash})
		return
	}
	canon, err := s.cfg.Codec.Encode(doc)
	if err != nil {
		s.have = false
		s.ingestLocked(ctx, true) //nolint:errcheck // l'état sera recalculé au prochain passage
		return
	}
	var ok bool
	if s.beforeWrite != nil {
		s.beforeWrite()
	}
	if force {
		err = WriteAtomic(s.cfg.Dir, s.cfg.FileName, canon, s.cfg.FileMode)
		ok = err == nil
	} else {
		ok, err = ReplaceIfUnchanged(s.cfg.Dir, s.cfg.FileName, expectedHash, canon, s.cfg.FileMode, s.cfg.Limits.MaxBytes)
	}
	if err != nil || !ok {
		// Le fichier a été modifié pendant l'opération (ou n'a pu être réécrit) :
		// on le laisse, et on recalcule l'état par rapport au nouveau commit.
		s.have = false
		s.ingestLocked(ctx, true) //nolint:errcheck // l'état sera recalculé au prochain passage
		return
	}
	h := sum(canon)
	s.have, s.lastHash, s.seenCommit = true, h, info.Hash
	s.accCommit, s.accBase, s.accNorm = info.Hash, doc, doc
	s.setState(Pending{Level: s.cfg.Level, Status: StatusClean, BaseCommit: info.Hash, FileHash: h})
}

func (s *Service) notify(info gitbackend.CommitInfo) {
	if s.cfg.OnCommit != nil {
		s.cfg.OnCommit(info)
	}
}
