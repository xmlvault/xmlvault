package ingest

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/xmlvault/xmlvault/internal/domain"
)

func TestReadRegularOK(t *testing.T) {
	p := filepath.Join(t.TempDir(), "data.xml")
	os.WriteFile(p, []byte("<a/>"), 0o600)
	got, err := ReadRegular(p, 100)
	if err != nil || string(got) != "<a/>" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestReadRegularMissing(t *testing.T) {
	_, err := ReadRegular(filepath.Join(t.TempDir(), "absent"), 100)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%v", err)
	}
}

func TestReadRegularRefusesUnsafe(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret.xml")
	os.WriteFile(secret, []byte("<secret/>"), 0o600)

	symlink := filepath.Join(dir, "link.xml")
	os.Symlink(secret, symlink)

	hard := filepath.Join(dir, "hard.xml")
	os.Link(secret, hard) // secret.xml a maintenant nlink = 2

	fifo := filepath.Join(dir, "fifo.xml")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "dir.xml")
	os.Mkdir(sub, 0o700)

	for name, p := range map[string]string{"lien symbolique": symlink, "lien dur": hard, "lien dur (original)": secret, "fifo": fifo, "dossier": sub} {
		done := make(chan error, 1)
		go func() { _, err := ReadRegular(p, 100); done <- err }()
		select {
		case err := <-done:
			if !errors.Is(err, ErrUnsafeFile) {
				t.Errorf("%s: err = %v", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: lecture bloquée", name)
		}
	}
}

func TestReadRegularRefusesDevice(t *testing.T) {
	if _, err := ReadRegular("/dev/zero", 100); !errors.Is(err, ErrUnsafeFile) {
		t.Fatalf("%v", err)
	}
}

func TestReadRegularTooLarge(t *testing.T) {
	p := filepath.Join(t.TempDir(), "data.xml")
	os.WriteFile(p, make([]byte, 101), 0o600)
	if _, err := ReadRegular(p, 100); !errors.Is(err, domain.ErrTooLarge) {
		t.Fatalf("%v", err)
	}
}

func TestWriteAtomic(t *testing.T) {
	dir := t.TempDir()
	if err := WriteAtomic(dir, "data.xml", []byte("v1"), 0o660); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(dir, "data.xml", []byte("v2"), 0o660); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "data.xml"))
	if string(got) != "v2" {
		t.Fatalf("%q", got)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "data.xml")); fi.Mode().Perm() != 0o660 {
		t.Fatalf("mode %v", fi.Mode())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temporaires résiduels: %v", entries)
	}
}

func TestWriteAtomicReplacesSymlinkWithoutFollowing(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "victime")
	os.WriteFile(target, []byte("intact"), 0o600)
	os.Symlink(target, filepath.Join(dir, "data.xml"))
	if err := WriteAtomic(dir, "data.xml", []byte("neuf"), 0o660); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(target); string(got) != "intact" {
		t.Fatalf("la cible du lien a été modifiée: %q", got)
	}
	if fi, _ := os.Lstat(filepath.Join(dir, "data.xml")); fi.Mode()&os.ModeSymlink != 0 {
		t.Fatal("le lien symbolique est toujours là")
	}
}
