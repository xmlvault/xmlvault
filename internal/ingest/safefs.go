package ingest

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/xmlvault/xmlvault/internal/domain"
)

// ErrUnsafeFile : le chemin n'est pas un fichier régulier simple (lien
// symbolique, lien dur, FIFO, périphérique, dossier...). Un utilisateur d'un
// dossier ne doit jamais pouvoir faire lire au serveur un autre fichier.
var ErrUnsafeFile = errors.New("fichier non sûr")

// ReadRegular lit au plus max octets de path. Il n'ouvre jamais un lien
// symbolique (O_NOFOLLOW), ne bloque jamais sur une FIFO (O_NONBLOCK) et
// contrôle le descripteur ouvert (fstat), pas le chemin : pas de fenêtre
// entre vérification et lecture. Retourne fs.ErrNotExist si absent.
func ReadRegular(path string, max int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ELOOP):
			return nil, fmt.Errorf("%w: lien symbolique", ErrUnsafeFile)
		case errors.Is(err, syscall.ENOENT):
			return nil, fs.ErrNotExist
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("%w: fichier non régulier", ErrUnsafeFile)
	}
	if st.Nlink > 1 {
		return nil, fmt.Errorf("%w: lien dur", ErrUnsafeFile)
	}
	if st.Size > max {
		return nil, domain.ErrTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, domain.ErrTooLarge
	}
	return data, nil
}

// WriteAtomic remplace dir/name par data : écriture dans un temporaire à nom
// aléatoire créé avec O_EXCL|O_NOFOLLOW (un utilisateur ne peut pas y pointer
// un lien), fsync, puis rename. Le rename remplace aussi un lien symbolique
// posé sur name, sans jamais le suivre.
func WriteAtomic(dir, name string, data []byte, mode os.FileMode) error {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".xmlvault-"+hex.EncodeToString(rnd[:])+".tmp")
	fd, err := syscall.Open(tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(mode.Perm()))
	if err != nil {
		return &fs.PathError{Op: "create", Path: tmp, Err: err}
	}
	f := os.NewFile(uintptr(fd), tmp)
	cleanup := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Chmod(mode.Perm()); err != nil { // indépendant de l'umask
		return cleanup(err)
	}
	if _, err := f.Write(data); err != nil {
		return cleanup(err)
	}
	if err := f.Sync(); err != nil {
		return cleanup(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		os.Remove(tmp)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// ReplaceIfUnchanged remplace dir/name par data seulement si le fichier a
// toujours le hash attendu (celui du contenu sur lequel data a été calculé).
// Il évite d'écraser un enregistrement fait par l'utilisateur pendant le
// traitement ; la fenêtre résiduelle (entre cette lecture et le rename) ne
// dépasse pas quelques microsecondes. Retourne false, nil si le fichier a changé.
func ReplaceIfUnchanged(dir, name, expectedHash string, data []byte, mode os.FileMode, max int64) (bool, error) {
	cur, err := ReadRegular(filepath.Join(dir, name), max)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrUnsafeFile) || errors.Is(err, domain.ErrTooLarge) {
			return false, nil
		}
		return false, err
	}
	if sum(cur) != expectedHash {
		return false, nil
	}
	if sum(data) == expectedHash {
		return true, nil // déjà identique
	}
	if err := WriteAtomic(dir, name, data, mode); err != nil {
		return false, err
	}
	return true, nil
}

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }
