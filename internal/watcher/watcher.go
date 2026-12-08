// Package watcher surveille le dossier d'un data.xml avec fsnotify.
//
// On surveille le dossier et non le fichier : les éditeurs enregistrent par
// renommage, ce qui remplace l'inode. Seuls les événements portant sur le nom
// exact du fichier comptent (les .swp, ~, temporaires sont ignorés). Un
// anti-rebond regroupe les rafales, les écritures partielles sont retentées,
// et un rescan périodique rattrape tout événement perdu.
package watcher

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"time"

	"github.com/fsnotify/fsnotify"
)

// Handler traite l'état du fichier. Voir ingest.Service.Ingest.
type Handler interface {
	Ingest(ctx context.Context, final bool) (retry bool, err error)
}

// Config configure un Watcher.
type Config struct {
	Dir     string
	File    string // nom du fichier (sans séparateur)
	Handler Handler

	Debounce   time.Duration // défaut 500 ms
	Rescan     time.Duration // défaut 30 s ; négatif : désactivé
	MaxRetries int           // tentatives supplémentaires sur contenu invalide ; défaut 3
	RetryDelay time.Duration // défaut = Debounce
	OnError    func(error)   // défaut : log
}

// Watcher déclenche Handler.Ingest sur changement du fichier.
type Watcher struct{ cfg Config }

// New valide la configuration.
func New(cfg Config) (*Watcher, error) {
	if cfg.Dir == "" || cfg.File == "" || cfg.Handler == nil {
		return nil, errors.New("watcher: Dir, File et Handler sont obligatoires")
	}
	if filepath.Base(cfg.File) != cfg.File || cfg.File == "." || cfg.File == ".." {
		return nil, fmt.Errorf("watcher: nom de fichier invalide %q", cfg.File)
	}
	if cfg.Debounce <= 0 {
		cfg.Debounce = 500 * time.Millisecond
	}
	if cfg.Rescan == 0 {
		cfg.Rescan = 30 * time.Second
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 3
	}
	if cfg.RetryDelay <= 0 {
		cfg.RetryDelay = cfg.Debounce
	}
	if cfg.OnError == nil {
		cfg.OnError = func(err error) { log.Printf("watcher %s: %v", cfg.Dir, err) }
	}
	cfg.Dir = filepath.Clean(cfg.Dir)
	return &Watcher{cfg: cfg}, nil
}

// Run bloque jusqu'à l'annulation de ctx (retourne nil) ou une erreur fatale.
// Une ingestion initiale est lancée au démarrage.
func (w *Watcher) Run(ctx context.Context) error {
	fw, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer fw.Close()
	if err := fw.Add(w.cfg.Dir); err != nil {
		return err
	}

	timer := time.NewTimer(0) // ingestion initiale
	defer timer.Stop()
	var rescan <-chan time.Time
	if w.cfg.Rescan > 0 {
		t := time.NewTicker(w.cfg.Rescan)
		defer t.Stop()
		rescan = t.C
	}

	attempt := 0
	for {
		select {
		case <-ctx.Done():
			return nil

		case ev, ok := <-fw.Events:
			if !ok {
				return errors.New("watcher: canal d'événements fermé")
			}
			if ev.Name == w.cfg.Dir && ev.Has(fsnotify.Remove|fsnotify.Rename) {
				return fmt.Errorf("watcher: dossier %s supprimé ou déplacé", w.cfg.Dir)
			}
			if filepath.Base(ev.Name) != w.cfg.File || ev.Op == fsnotify.Chmod {
				continue
			}
			attempt = 0
			timer.Reset(w.cfg.Debounce)

		case err, ok := <-fw.Errors:
			if !ok {
				return errors.New("watcher: canal d'erreurs fermé")
			}
			w.cfg.OnError(err)

		case <-rescan:
			if attempt == 0 {
				timer.Reset(0)
			}

		case <-timer.C:
			final := attempt >= w.cfg.MaxRetries
			retry, err := w.cfg.Handler.Ingest(ctx, final)
			if ctx.Err() != nil {
				return nil // arrêt demandé : l'erreur éventuelle n'en est pas une
			}
			if err != nil {
				w.cfg.OnError(err)
			}
			if err == nil && retry && !final {
				attempt++
				timer.Reset(w.cfg.RetryDelay)
			} else {
				attempt = 0
			}
		}
	}
}
