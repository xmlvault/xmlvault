package ingest

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
)

// AutoCommitter enveloppe un Service pour le watcher : une modification en
// attente dont le fichier reste inchangé pendant Delay est committée avec un
// message généré (compteurs seulement, jamais de contenu).
type AutoCommitter struct {
	svc     *Service
	delay   time.Duration
	author  gitbackend.Identity
	onError func(error)

	mu    sync.Mutex
	timer *time.Timer
	armed string // FileHash pour lequel le minuteur est armé
}

// NewAutoCommitter crée l'enveloppe. delay doit être > 0.
func NewAutoCommitter(svc *Service, delay time.Duration, author gitbackend.Identity, onError func(error)) (*AutoCommitter, error) {
	if svc == nil || delay <= 0 {
		return nil, errors.New("ingest: service et délai positif requis")
	}
	if onError == nil {
		onError = func(err error) { log.Printf("auto-commit: %v", err) }
	}
	return &AutoCommitter{svc: svc, delay: delay, author: author, onError: onError}, nil
}

// Ingest implémente watcher.Handler.
func (a *AutoCommitter) Ingest(ctx context.Context, final bool) (bool, error) {
	retry, err := a.svc.Ingest(ctx, final)
	if err == nil {
		a.arm(a.svc.Pending())
	}
	return retry, err
}

func (a *AutoCommitter) arm(p Pending) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p.Status != StatusPending {
		if a.timer != nil {
			a.timer.Stop()
		}
		a.armed = ""
		return
	}
	if p.FileHash == a.armed {
		return // inchangé : le minuteur court déjà
	}
	if a.timer != nil {
		a.timer.Stop()
	}
	hash := p.FileHash
	a.armed = hash
	a.timer = time.AfterFunc(a.delay, func() { a.fire(hash) })
}

func (a *AutoCommitter) fire(hash string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	p := a.svc.Pending()
	if p.Status != StatusPending || p.FileHash != hash {
		return
	}
	_, err := a.svc.Commit(ctx, CommitRequest{
		ExpectedFileHash: hash,
		Message:          "Mise à jour automatique : " + domain.Summarize(p.Changes),
		Author:           a.author,
	})
	a.mu.Lock()
	if a.armed == hash {
		a.armed = ""
	}
	a.mu.Unlock()
	switch {
	case err == nil, errors.Is(err, ErrStale), errors.Is(err, ErrNothingToCommit):
	default:
		a.onError(err)
	}
}

// Close arrête le minuteur.
func (a *AutoCommitter) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.timer != nil {
		a.timer.Stop()
	}
}
