package ingest

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/xmlvault/xmlvault/internal/domain"
)

// ErrInvalidContent : le contenu envoyé par l'éditeur web n'est pas un
// fichier lisible dans le format du dossier ; rien n'est écrit.
var ErrInvalidContent = errors.New("contenu invalide pour ce format")

// WorkingFile est le fichier du dossier tel qu'il est sur le disque.
type WorkingFile struct {
	Name    string // nom dans le dossier (data.xml, diagramme.drawio)
	Content []byte
	Hash    string // sha256 du contenu
}

// ReadWorking lit le fichier du dossier (éditeur web). S'il est absent ou non
// sûr, une ingestion le rétablit d'abord depuis la branche.
func (s *Service) ReadWorking(ctx context.Context) (WorkingFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.readWorkingLocked()
	if err == nil {
		return f, nil
	}
	if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrUnsafeFile) {
		return WorkingFile{}, err
	}
	if _, err := s.ingestLocked(ctx, true); err != nil {
		return WorkingFile{}, err
	}
	return s.readWorkingLocked()
}

func (s *Service) readWorkingLocked() (WorkingFile, error) {
	data, err := ReadRegular(filepath.Join(s.cfg.Dir, s.cfg.FileName), s.cfg.Limits.MaxBytes)
	if err != nil {
		return WorkingFile{}, err
	}
	return WorkingFile{Name: s.cfg.FileName, Content: data, Hash: sum(data)}, nil
}

// WriteWorking remplace le fichier du dossier par data (enregistrement depuis
// l'éditeur web), seulement s'il a toujours le hash baseHash que l'éditeur a
// chargé : sinon ErrStale, et rien n'est écrit. Le contenu doit être lisible
// dans le format du dossier (ErrInvalidContent sinon). Le fichier est ensuite
// ingéré comme après un enregistrement local : il peut être réécrit (vault:*,
// droits du dossier secure), d'où le fichier retourné, à recharger dans
// l'éditeur s'il diffère de data.
func (s *Service) WriteWorking(ctx context.Context, baseHash string, data []byte) (WorkingFile, Pending, error) {
	if int64(len(data)) > s.cfg.Limits.MaxBytes {
		return WorkingFile{}, Pending{}, domain.ErrTooLarge
	}
	if _, err := s.cfg.Codec.Decode(data, s.cfg.Limits); err != nil {
		return WorkingFile{}, Pending{}, fmt.Errorf("%w : %s", ErrInvalidContent, describeInvalid(err))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ok, err := ReplaceIfUnchanged(s.cfg.Dir, s.cfg.FileName, baseHash, data, s.cfg.FileMode, s.cfg.Limits.MaxBytes)
	if err != nil {
		return WorkingFile{}, Pending{}, err
	}
	if !ok {
		return WorkingFile{}, Pending{}, ErrStale
	}
	if _, err := s.ingestLocked(ctx, true); err != nil {
		return WorkingFile{}, Pending{}, err
	}
	f, err := s.readWorkingLocked()
	if err != nil {
		return WorkingFile{}, Pending{}, err
	}
	p := s.state
	p.Changes = append([]domain.Change(nil), p.Changes...)
	return f, p, nil
}

// Render produit le fichier du dossier (au format du dossier) pour une
// version committée : consultation d'une ancienne version dans l'éditeur.
func (s *Service) Render(d *domain.Document) (WorkingFile, error) {
	data, err := s.cfg.Codec.Encode(d)
	if err != nil {
		return WorkingFile{}, err
	}
	return WorkingFile{Name: s.cfg.FileName, Content: data, Hash: sum(data)}, nil
}
