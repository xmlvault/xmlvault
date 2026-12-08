// Package ingest implémente la chaîne d'ingestion d'un dossier surveillé :
// lecture sûre, parsing durci, validation XSD, normalisation des vault:*,
// contrôle des droits, diff par nœud contre la dernière version de la branche,
// puis publication d'une « modification en attente ».
package ingest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/domain/xsd"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
)

// Repo est la partie de gitbackend.GitBackend dont le service a besoin.
type Repo interface {
	ReadFile(ctx context.Context, branch string) (data []byte, commit string, err error)
	ReadFileAt(ctx context.Context, branch, commit string) ([]byte, error)
	Commit(ctx context.Context, branch string, data []byte, parent, message string, author gitbackend.Identity) (gitbackend.CommitInfo, error)
}

// Codec traduit le fichier du dossier vers le modèle interne (celui qui est
// versionné, domain.Marshal) et inversement.
type Codec interface {
	// Decode lit le fichier non fiable.
	Decode(data []byte, lim domain.Limits) (*domain.Document, error)
	// Encode produit le fichier à écrire dans le dossier.
	Encode(d *domain.Document) ([]byte, error)
	// Prepare attribue ou restaure les vault:* de cur (voir domain.Normalize) ;
	// changed indique que le fichier doit être réécrit pour en tenir compte.
	Prepare(cur, prev, base *domain.Document, level domain.Origin, newID func() string) (changed bool, err error)
	// Canonical indique que le fichier est réécrit dans la forme du serveur
	// après chaque commit.
	Canonical() bool
}

// XMLCodec est le format par défaut : le fichier est la forme interne
// elle-même, attributs vault:* compris.
type XMLCodec struct{}

// Decode : domain.Parse.
func (XMLCodec) Decode(data []byte, lim domain.Limits) (*domain.Document, error) {
	return domain.Parse(bytes.NewReader(data), lim)
}

// Encode : domain.Marshal.
func (XMLCodec) Encode(d *domain.Document) ([]byte, error) { return domain.Marshal(d) }

// Prepare : domain.Normalize.
func (XMLCodec) Prepare(cur, prev, base *domain.Document, level domain.Origin, newID func() string) (bool, error) {
	return domain.Normalize(cur, prev, base, level, newID).Changed(), nil
}

// Canonical vaut true.
func (XMLCodec) Canonical() bool { return true }

// Status est l'état d'un dossier surveillé.
type Status string

const (
	StatusClean    Status = "clean"    // identique à la branche
	StatusPending  Status = "pending"  // modifications à valider en commit
	StatusRejected Status = "rejected" // fichier invalide : rien n'est committable
)

// Pending est l'état courant d'un dossier : sa « modification en attente ».
type Pending struct {
	Level      domain.Origin
	Status     Status
	BaseCommit string
	FileHash   string
	Changes    []domain.Change
	Reverted   int    // modifications annulées par les droits (secure)
	Reason     string // motif du rejet, sans contenu de fichier
	DetectedAt time.Time
}

// Config configure le service d'un dossier.
type Config struct {
	Level     domain.Origin // OriginPublic ou OriginSecure
	Dir       string        // dossier surveillé
	FileName  string        // défaut : data.xml
	Codec     Codec         // format du fichier ; défaut : XMLCodec
	Branch    string        // branche liée à ce dossier
	Git       Repo
	Validator xsd.Validator
	Limits    domain.Limits // zéro : domain.DefaultLimits()
	Audit     audit.Logger  // défaut : audit.Nop
	Clock     func() time.Time
	NewID     func() string // défaut : domain.NewUUID
	FileMode  os.FileMode   // mode des fichiers écrits ; défaut 0660
	// OnCommit est appelé après un Commit ou un Restore réussi, verrou du
	// service tenu : il doit être non bloquant (par exemple Orchestrator.Trigger).
	OnCommit func(gitbackend.CommitInfo)
}

// Service ingère les modifications d'un seul dossier. Les appels sont sérialisés.
type Service struct {
	cfg Config
	mu  sync.Mutex

	// beforeWrite est un point d'injection des tests : il est appelé juste
	// avant une réécriture du fichier par le serveur.
	beforeWrite func()

	have       bool
	lastHash   string // hash du fichier tel que laissé sur le disque (écritures du serveur comprises)
	seenCommit string // commit de la branche lors du dernier passage (même rejeté)

	// État accepté : le commit de référence, son document, et le dernier
	// document normalisé (ids déjà attribués mais pas encore committés).
	accCommit string
	accBase   *domain.Document
	accNorm   *domain.Document

	state Pending
}

// Dir retourne le dossier surveillé.
func (s *Service) Dir() string { return s.cfg.Dir }

// Level retourne le niveau du dossier surveillé.
func (s *Service) Level() domain.Origin { return s.cfg.Level }

// New valide la configuration.
func New(cfg Config) (*Service, error) {
	if cfg.Level != domain.OriginPublic && cfg.Level != domain.OriginSecure {
		return nil, errors.New("ingest: niveau invalide")
	}
	if cfg.Dir == "" || cfg.Branch == "" || cfg.Git == nil || cfg.Validator == nil {
		return nil, errors.New("ingest: Dir, Branch, Git et Validator sont obligatoires")
	}
	if cfg.FileName == "" {
		cfg.FileName = "data.xml"
	}
	if cfg.Codec == nil {
		cfg.Codec = XMLCodec{}
	}
	if cfg.Limits == (domain.Limits{}) {
		cfg.Limits = domain.DefaultLimits()
	}
	if cfg.Audit == nil {
		cfg.Audit = audit.Nop{}
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.NewID == nil {
		cfg.NewID = domain.NewUUID
	}
	if cfg.FileMode == 0 {
		cfg.FileMode = 0o660
	}
	return &Service{cfg: cfg, state: Pending{Level: cfg.Level, Status: StatusClean}}, nil
}

// Pending retourne l'état courant (copie).
func (s *Service) Pending() Pending {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.state
	p.Changes = append([]domain.Change(nil), p.Changes...)
	return p
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (s *Service) record(action, detail string) {
	s.cfg.Audit.Record(audit.Event{Time: s.cfg.Clock(), Actor: "system", Action: action, Level: string(s.cfg.Level), Detail: detail})
}

// Ingest traite l'état actuel du fichier. final=false tolère une écriture
// partielle : un contenu invalide ne change rien et retourne retry=true ; le
// watcher rappelle ensuite, et final=true à la dernière tentative.
func (s *Service) Ingest(ctx context.Context, final bool) (retry bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ingestLocked(ctx, final)
}

func (s *Service) ingestLocked(ctx context.Context, final bool) (retry bool, err error) {
	path := filepath.Join(s.cfg.Dir, s.cfg.FileName)
	data, err := ReadRegular(path, s.cfg.Limits.MaxBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, s.restore(ctx, audit.ActionFileRestored, "fichier absent")
	case errors.Is(err, ErrUnsafeFile):
		s.record(audit.ActionUnsafeFile, "fichier non sûr remplacé par la version de la branche")
		return false, s.restore(ctx, audit.ActionFileRestored, "fichier non sûr")
	case errors.Is(err, domain.ErrTooLarge):
		const reason = "fichier trop volumineux"
		if s.state.Status == StatusRejected && s.state.Reason == reason {
			return false, nil // déjà signalé : ne pas répéter l'audit à chaque rescan
		}
		return false, s.reject(ctx, sum(nil), reason)
	case err != nil:
		return false, err
	}
	hash := sum(data)

	baseData, commit, err := s.cfg.Git.ReadFile(ctx, s.cfg.Branch)
	if err != nil {
		return false, err
	}
	if s.have && hash == s.lastHash && commit == s.seenCommit {
		return false, nil
	}
	baseDoc, err := domain.Parse(bytes.NewReader(baseData), s.cfg.Limits)
	if err != nil {
		return false, fmt.Errorf("ingest: version de la branche illisible: %w", err)
	}

	// La branche a avancé sans nous (fusion de l'orchestrateur, commit externe).
	baseChanged := s.accBase != nil && s.accCommit != commit

	// Fichier propre et inchangé depuis le dernier passage : on adopte la nouvelle base.
	if baseChanged && s.state.Status == StatusClean && hash == s.lastHash {
		if s.beforeWrite != nil {
			s.beforeWrite()
		}
		file, err := s.cfg.Codec.Encode(baseDoc)
		if err != nil {
			return false, fmt.Errorf("ingest: écriture du fichier: %w", err)
		}
		replaced, err := ReplaceIfUnchanged(s.cfg.Dir, s.cfg.FileName, hash, file, s.cfg.FileMode, s.cfg.Limits.MaxBytes)
		if err != nil {
			return false, err
		}
		if !replaced {
			s.have = false
			return !final, nil
		}
		h := sum(file)
		s.have, s.lastHash, s.seenCommit = true, h, commit
		s.accCommit, s.accBase, s.accNorm = commit, baseDoc, baseDoc
		s.setState(Pending{Level: s.cfg.Level, Status: StatusClean, BaseCommit: commit, FileHash: h})
		return false, nil
	}

	cur, err := s.cfg.Codec.Decode(data, s.cfg.Limits)
	if err != nil {
		if !final {
			return true, nil
		}
		return false, s.rejectAt(hash, commit, describeInvalid(err))
	}
	canon, err := domain.Marshal(cur)
	if err == nil {
		err = s.cfg.Validator.Validate(canon)
	}
	if err != nil {
		if !final {
			return true, nil
		}
		return false, s.rejectAt(hash, commit, describeInvalid(err))
	}

	// Dossier secure dont la base a avancé : le fichier est d'abord contrôlé
	// contre l'ANCIENNE base (seules les vraies violations sont auditées),
	// puis rebasé sur la nouvelle.
	rebase := s.cfg.Level == domain.OriginSecure && baseChanged
	ref, prev := baseDoc, (*domain.Document)(nil)
	if rebase {
		ref, prev = s.accBase, s.accNorm
	} else if s.accCommit == commit {
		prev = s.accNorm
	}
	normalized, err := s.cfg.Codec.Prepare(cur, prev, ref, s.cfg.Level, s.cfg.NewID)
	if err != nil {
		if !final {
			return true, nil
		}
		return false, s.rejectAt(hash, commit, describeInvalid(err))
	}

	var reverted []domain.Change
	if s.cfg.Level == domain.OriginSecure {
		if reverted, err = domain.EnforceSecureRights(ref, cur); err != nil {
			return false, fmt.Errorf("ingest: droits: %w", err)
		}
	}
	var reattached []domain.Reattachment
	if rebase {
		// Les nœuds conservés par un arbitrage admin le sont aussi dans le
		// fichier local. Le contrôle de base est alors déjà fait (droits
		// appliqués contre ref ci-dessus) : il ne doit pas voir l'adoption
		// comme une modification de nœud public.
		mergeBase := ref
		if domain.AdoptRetained(cur, baseDoc) > 0 {
			mergeBase = nil
		}
		merged, orphans, err := domain.MergePublic(mergeBase, cur, domain.PublicView(baseDoc))
		if err != nil {
			return false, fmt.Errorf("ingest: rebase: %w", err)
		}
		if len(orphans) > 0 {
			if reattached, err = domain.ReattachOrphans(merged, cur, orphans); err != nil {
				return false, fmt.Errorf("ingest: rebase: %w", err)
			}
		}
		cur = merged
	}
	// Une annulation de droits ou un rebase peut laisser une référence secure
	// sans cible : elle est retirée (invariant de domain.DropDanglingRefs).
	dropped := domain.DropDanglingRefs(cur)
	changes, err := domain.Diff(baseDoc, cur)
	if err != nil {
		return false, fmt.Errorf("ingest: diff: %w", err)
	}
	if s.cfg.Level == domain.OriginSecure {
		changes = domain.FilterSecureView(changes)
	}

	diskHash := hash
	if normalized || len(reverted) > 0 || rebase || dropped > 0 {
		canon, err := domain.Marshal(cur)
		if err != nil {
			return false, fmt.Errorf("ingest: sérialisation: %w", err)
		}
		if err := s.cfg.Validator.Validate(canon); err != nil {
			return false, fmt.Errorf("ingest: version normalisée non conforme: %w", err)
		}
		out, err := s.cfg.Codec.Encode(cur)
		if err != nil {
			return false, fmt.Errorf("ingest: écriture du fichier: %w", err)
		}
		if s.beforeWrite != nil {
			s.beforeWrite()
		}
		replaced, err := ReplaceIfUnchanged(s.cfg.Dir, s.cfg.FileName, hash, out, s.cfg.FileMode, s.cfg.Limits.MaxBytes)
		if err != nil {
			return false, err
		}
		if !replaced {
			// l'utilisateur a enregistré pendant le traitement : on ne l'écrase pas,
			// le prochain passage repartira de son fichier.
			s.have = false
			return !final, nil
		}
		diskHash = sum(out)
	}
	if len(reverted) > 0 {
		s.record(audit.ActionChangeReverted, describeReverted(reverted))
	}
	if len(reattached) > 0 {
		s.record(audit.ActionOrphanReattached, describeReattached(reattached))
	}

	st := StatusPending
	if len(changes) == 0 {
		st = StatusClean
	}
	s.have, s.lastHash, s.seenCommit = true, diskHash, commit
	s.accCommit, s.accBase, s.accNorm = commit, baseDoc, cur
	s.setState(Pending{Level: s.cfg.Level, Status: st, BaseCommit: commit, FileHash: diskHash, Changes: changes, Reverted: len(reverted)})
	return false, nil
}

func (s *Service) setState(p Pending) {
	if p.Status == s.state.Status && p.Status != StatusClean {
		p.DetectedAt = s.state.DetectedAt
	} else {
		p.DetectedAt = s.cfg.Clock()
	}
	s.state = p
}

// restore réécrit le fichier depuis la branche.
func (s *Service) restore(ctx context.Context, action, detail string) error {
	baseData, commit, err := s.cfg.Git.ReadFile(ctx, s.cfg.Branch)
	if err != nil {
		return err
	}
	baseDoc, err := domain.Parse(bytes.NewReader(baseData), s.cfg.Limits)
	if err != nil {
		return fmt.Errorf("ingest: version de la branche illisible: %w", err)
	}
	file, err := s.cfg.Codec.Encode(baseDoc)
	if err != nil {
		return fmt.Errorf("ingest: écriture du fichier: %w", err)
	}
	if err := WriteAtomic(s.cfg.Dir, s.cfg.FileName, file, s.cfg.FileMode); err != nil {
		return err
	}
	h := sum(file)
	s.have, s.lastHash, s.seenCommit = true, h, commit
	s.accCommit, s.accBase, s.accNorm = commit, baseDoc, baseDoc
	s.setState(Pending{Level: s.cfg.Level, Status: StatusClean, BaseCommit: commit, FileHash: h})
	s.record(action, detail)
	return nil
}

func (s *Service) reject(ctx context.Context, hash, reason string) error {
	_, commit, err := s.cfg.Git.ReadFile(ctx, s.cfg.Branch)
	if err != nil {
		return err
	}
	return s.rejectAt(hash, commit, reason)
}

func (s *Service) rejectAt(hash, commit, reason string) error {
	s.have, s.lastHash, s.seenCommit = true, hash, commit
	s.setState(Pending{Level: s.cfg.Level, Status: StatusRejected, BaseCommit: commit, FileHash: hash, Reason: reason})
	s.record(audit.ActionInvalidFile, reason)
	return nil
}

func describeInvalid(err error) string {
	var ve *xsd.ValidationError
	if errors.As(err, &ve) {
		msgs := ve.Messages
		if len(msgs) > 5 {
			msgs = msgs[:5]
		}
		return "non conforme au schéma XSD : " + strings.Join(msgs, " ; ")
	}
	// Un format peut donner un motif sûr (sans contenu du fichier).
	var sr interface{ SafeReason() string }
	if errors.As(err, &sr) {
		return sr.SafeReason()
	}
	return "XML invalide ou hors limites"
}

func describeReverted(cs []domain.Change) string {
	paths := make([]string, 0, 10)
	for _, c := range cs {
		if len(paths) == cap(paths) {
			break
		}
		if c.Path != "" {
			paths = append(paths, string(c.Kind)+" "+c.Path)
		}
	}
	return fmt.Sprintf("%d modification(s) de nœuds publics annulée(s) : %s", len(cs), strings.Join(paths, ", "))
}

func describeReattached(rs []domain.Reattachment) string {
	paths := make([]string, 0, 10)
	for _, r := range rs {
		if len(paths) == cap(paths) {
			break
		}
		paths = append(paths, r.Path)
	}
	return fmt.Sprintf("%d nœud(s) secure rattaché(s) à un ancêtre restant après suppression en amont : %s", len(rs), strings.Join(paths, ", "))
}
