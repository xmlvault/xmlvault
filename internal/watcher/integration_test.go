package watcher_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/domain/xsd"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
	"github.com/xmlvault/xmlvault/internal/ingest"
	"github.com/xmlvault/xmlvault/internal/watcher"
)

type rig struct {
	pubDir, secDir string
	pub, sec       *ingest.Service
	log            *audit.Memory
}

func setup(t *testing.T) *rig {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git indisponible")
	}
	root := t.TempDir()
	cfg := gitbackend.Config{
		RepoDir:   filepath.Join(root, "vault.git"),
		PublicDir: filepath.Join(root, "work", "public"),
		SecureDir: filepath.Join(root, "work", "secure"),
	}
	g, err := gitbackend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := domain.Parse(strings.NewReader(`<catalog><item sku="A"><name>x</name></item></catalog>`), domain.DefaultLimits())
	domain.Normalize(d, nil, nil, domain.OriginPublic, domain.NewUUID)
	seed, _ := domain.Marshal(d)
	if err := g.Init(context.Background(), seed); err != nil {
		t.Fatal(err)
	}
	r := &rig{pubDir: cfg.PublicDir, secDir: cfg.SecureDir, log: &audit.Memory{}}
	mk := func(level domain.Origin, dir, branch string) *ingest.Service {
		s, err := ingest.New(ingest.Config{Level: level, Dir: dir, Branch: branch, Git: g, Validator: &xsd.Fake{}, Audit: r.log})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	r.pub = mk(domain.OriginPublic, cfg.PublicDir, gitbackend.BranchPublic)
	r.sec = mk(domain.OriginSecure, cfg.SecureDir, gitbackend.BranchSecure)
	return r
}

func (r *rig) run(t *testing.T, dir string, s *ingest.Service) {
	t.Helper()
	w, err := watcher.New(watcher.Config{Dir: dir, File: "data.xml", Handler: s,
		Debounce: 50 * time.Millisecond, Rescan: 200 * time.Millisecond, RetryDelay: 30 * time.Millisecond,
		OnError: func(err error) { t.Errorf("watcher: %v", err) }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("délai dépassé : %s", what)
}

func TestEndToEndPublicEdit(t *testing.T) {
	r := setup(t)
	r.run(t, r.pubDir, r.pub)
	eventually(t, "ingestion initiale", func() bool { return r.pub.Pending().BaseCommit != "" })

	p := filepath.Join(r.pubDir, "data.xml")
	b, _ := os.ReadFile(p)

	// écriture partielle, puis fichier complet quelques ms plus tard
	full := strings.Replace(string(b), ">x<", ">modifié<", 1)
	os.WriteFile(p, []byte(full[:len(full)/2]), 0o660)
	time.Sleep(60 * time.Millisecond)
	os.WriteFile(p, []byte(full), 0o660)

	eventually(t, "modification en attente", func() bool { return r.pub.Pending().Status == ingest.StatusPending })
	if got := r.pub.Pending(); len(got.Changes) != 1 || got.Changes[0].Kind != domain.Modified {
		t.Fatalf("%+v", got)
	}
	for _, e := range r.log.Events() {
		if e.Action == audit.ActionInvalidFile {
			t.Fatalf("l'écriture partielle ne doit pas être rejetée: %+v", e)
		}
	}
}

func TestEndToEndSecureRevert(t *testing.T) {
	r := setup(t)
	r.run(t, r.secDir, r.sec)
	eventually(t, "ingestion initiale", func() bool { return r.sec.Pending().BaseCommit != "" })

	p := filepath.Join(r.secDir, "data.xml")
	b, _ := os.ReadFile(p)
	// enregistrement « façon éditeur » : temporaire puis renommage
	tmp := filepath.Join(r.secDir, ".data.xml.swp")
	os.WriteFile(tmp, []byte(strings.Replace(string(b), ">x<", ">piraté<", 1)), 0o660)
	os.Rename(tmp, p)

	eventually(t, "annulation auditée", func() bool {
		for _, e := range r.log.Events() {
			if e.Action == audit.ActionChangeReverted {
				return true
			}
		}
		return false
	})
	after, _ := os.ReadFile(p)
	if strings.Contains(string(after), "piraté") {
		t.Fatalf("modification non annulée:\n%s", after)
	}
	// le serveur a réécrit le fichier : aucune boucle d'ingestion
	time.Sleep(500 * time.Millisecond)
	if n := len(r.log.Events()); n != 1 {
		t.Fatalf("%d événements d'audit (boucle ?): %+v", n, r.log.Events())
	}
}
