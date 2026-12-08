// Package versions expose l'historique, les diffs entre versions et les
// étiquettes d'UNE branche. Un Service est construit pour une branche et n'en
// connaît aucune autre : le service du niveau public ne détient aucune
// référence à secure.
package versions

import (
	"bytes"
	"context"
	"fmt"
	"regexp"

	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
)

// Repo est la partie de gitbackend.GitBackend utilisée ici.
type Repo interface {
	Log(ctx context.Context, branch string, skip, limit int) ([]gitbackend.CommitInfo, error)
	ReadFileAt(ctx context.Context, branch, commit string) ([]byte, error)
	CreateTag(ctx context.Context, branch, name, commit, message string, tagger gitbackend.Identity) (gitbackend.TagInfo, error)
	ListTags(ctx context.Context, branch string) ([]gitbackend.TagInfo, error)
}

// Service travaille sur une seule branche.
type Service struct {
	repo   Repo
	branch string
	limits domain.Limits
}

// New crée le service d'une branche (public ou secure).
func New(repo Repo, branch string) (*Service, error) {
	if repo == nil || (branch != gitbackend.BranchPublic && branch != gitbackend.BranchSecure) {
		return nil, fmt.Errorf("%w: versions.New", gitbackend.ErrInvalidInput)
	}
	return &Service{repo: repo, branch: branch, limits: domain.DefaultLimits()}, nil
}

// WithLimits remplace les limites du parseur (format draw.io : attributs
// longs). À appeler avant toute utilisation.
func (s *Service) WithLimits(l domain.Limits) *Service {
	s.limits = l
	return s
}

// Branch retourne la branche du service.
func (s *Service) Branch() string { return s.branch }

// Log retourne l'historique, du plus récent au plus ancien.
func (s *Service) Log(ctx context.Context, skip, limit int) ([]gitbackend.CommitInfo, error) {
	return s.repo.Log(ctx, s.branch, skip, limit)
}

// Tags retourne les versions nommées.
func (s *Service) Tags(ctx context.Context) ([]gitbackend.TagInfo, error) {
	return s.repo.ListTags(ctx, s.branch)
}

var (
	hashRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// Resolve transforme une référence (hash complet, ou nom d'étiquette) en hash.
// Toute référence inconnue donne gitbackend.ErrNotFound.
func (s *Service) Resolve(ctx context.Context, ref string) (string, error) {
	if hashRe.MatchString(ref) {
		return ref, nil
	}
	if !nameRe.MatchString(ref) {
		return "", gitbackend.ErrNotFound
	}
	tags, err := s.repo.ListTags(ctx, s.branch)
	if err != nil {
		return "", err
	}
	for _, t := range tags {
		if t.Name == ref {
			return t.Commit, nil
		}
	}
	return "", gitbackend.ErrNotFound
}

// CreateTag nomme une version (hash ou étiquette existante) ; l'étiquette est immuable.
func (s *Service) CreateTag(ctx context.Context, name, version, message string, tagger gitbackend.Identity) (gitbackend.TagInfo, error) {
	hash, err := s.Resolve(ctx, version)
	if err != nil {
		return gitbackend.TagInfo{}, err
	}
	return s.repo.CreateTag(ctx, s.branch, name, hash, message, tagger)
}

// Document retourne une version (hash ou étiquette) et son hash.
func (s *Service) Document(ctx context.Context, ref string) (*domain.Document, string, error) {
	hash, err := s.Resolve(ctx, ref)
	if err != nil {
		return nil, "", err
	}
	d, err := s.load(ctx, hash)
	return d, hash, err
}

func (s *Service) load(ctx context.Context, ref string) (*domain.Document, error) {
	hash, err := s.Resolve(ctx, ref)
	if err != nil {
		return nil, err
	}
	data, err := s.repo.ReadFileAt(ctx, s.branch, hash)
	if err != nil {
		return nil, err
	}
	doc, err := domain.Parse(bytes.NewReader(data), s.limits)
	if err != nil {
		return nil, fmt.Errorf("versions: version %s illisible: %w", hash[:8], err)
	}
	return doc, nil
}

// Diff retourne les changements par nœud entre deux versions (hash ou étiquettes).
func (s *Service) Diff(ctx context.Context, from, to string) ([]domain.Change, error) {
	a, err := s.load(ctx, from)
	if err != nil {
		return nil, err
	}
	b, err := s.load(ctx, to)
	if err != nil {
		return nil, err
	}
	return domain.Diff(a, b)
}
