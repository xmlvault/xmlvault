// Package testenv monte, pour les tests, la pile complète sur un vrai dépôt
// git temporaire : deux dossiers surveillés, orchestrateur, SQLite, auth et
// les trois services. Il n'est importé que par des fichiers _test.go.
package testenv

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xmlvault/xmlvault/internal/auth"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/domain/xsd"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
	"github.com/xmlvault/xmlvault/internal/ingest"
	"github.com/xmlvault/xmlvault/internal/orchestrator"
	"github.com/xmlvault/xmlvault/internal/rbac"
	"github.com/xmlvault/xmlvault/internal/serviceadmin"
	"github.com/xmlvault/xmlvault/internal/servicepublic"
	"github.com/xmlvault/xmlvault/internal/servicesecure"
	"github.com/xmlvault/xmlvault/internal/store"
	"github.com/xmlvault/xmlvault/internal/versions"
)

// Password est le mot de passe de tous les comptes de test.
const Password = "mot de passe de test"

// Env est la pile de test.
type Env struct {
	T        *testing.T
	Ctx      context.Context
	Git      *gitbackend.CLI
	Dirs     gitbackend.Config
	DB       *store.DB
	Auth     *auth.Service
	Orch     *orchestrator.Orchestrator
	PubIng   *ingest.Service
	SecIng   *ingest.Service
	Public   *servicepublic.Service
	Secure   *servicesecure.Service
	Admin    *serviceadmin.Service
	Accounts map[rbac.Role]rbac.Principal // un compte connecté par rôle
}

// New monte la pile. Le document initial : catalog > item A (name x), item B (name y).
func New(t *testing.T) *Env {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git indisponible")
	}
	ctx := context.Background()
	root := t.TempDir()
	e := &Env{T: t, Ctx: ctx, Dirs: gitbackend.Config{
		RepoDir:   filepath.Join(root, "vault.git"),
		PublicDir: filepath.Join(root, "work", "public"),
		SecureDir: filepath.Join(root, "work", "secure"),
		Timeout:   30 * time.Second,
	}}
	var err error
	if e.Git, err = gitbackend.New(e.Dirs); err != nil {
		t.Fatal(err)
	}
	d, err := domain.Parse(strings.NewReader(`<catalog><item sku="A"><name>x</name></item><item sku="B"><name>y</name></item></catalog>`), domain.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	domain.Normalize(d, nil, nil, domain.OriginPublic, domain.NewUUID)
	seed, _ := domain.Marshal(d)
	if err := e.Git.Init(ctx, seed); err != nil {
		t.Fatal(err)
	}
	if e.DB, err = store.Open(filepath.Join(root, "xmlvault.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.DB.Close() })
	log := e.DB.Audit()
	val := &xsd.Fake{}

	mk := func(level domain.Origin, dir, branch string, hook func(gitbackend.CommitInfo)) *ingest.Service {
		s, err := ingest.New(ingest.Config{Level: level, Dir: dir, Branch: branch, Git: e.Git, Validator: val, Audit: log, OnCommit: hook})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Ingest(ctx, true); err != nil {
			t.Fatal(err)
		}
		return s
	}
	e.PubIng = mk(domain.OriginPublic, e.Dirs.PublicDir, gitbackend.BranchPublic, nil)
	e.SecIng = mk(domain.OriginSecure, e.Dirs.SecureDir, gitbackend.BranchSecure, nil)
	if e.Orch, err = orchestrator.New(orchestrator.Config{Git: e.Git, Validator: val, Secure: e.SecIng, Conflicts: e.DB.Conflicts(),
		Audit: log, Interval: time.Hour, OnError: func(err error) { t.Logf("orchestrator: %v", err) }}); err != nil {
		t.Fatal(err)
	}
	pubVer, _ := versions.New(e.Git, gitbackend.BranchPublic)
	secVer, _ := versions.New(e.Git, gitbackend.BranchSecure)
	if e.Public, err = servicepublic.New(e.PubIng, pubVer, log); err != nil {
		t.Fatal(err)
	}
	if e.Secure, err = servicesecure.New(e.SecIng, secVer, e.Orch, log); err != nil {
		t.Fatal(err)
	}
	if e.Auth, err = auth.New(auth.Config{Store: e.DB.Accounts(), SigningKey: bytes.Repeat([]byte{7}, 32), Audit: log,
		Argon2: auth.Argon2Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}, IPBurst: 1000}); err != nil {
		t.Fatal(err)
	}
	if e.Admin, err = serviceadmin.New(serviceadmin.Config{Orchestrator: e.Orch, Conflicts: e.DB.Conflicts(), Auth: e.Auth, Audit: log}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Auth.Bootstrap(ctx, "admin", Password); err != nil {
		t.Fatal(err)
	}
	e.Accounts = map[rbac.Role]rbac.Principal{rbac.RoleAdmin: e.Login("admin")}
	for name, role := range map[string]rbac.Role{"ursula": rbac.RoleUser, "sam": rbac.RoleSecureUser} {
		if _, err := e.Auth.CreateUser(ctx, auth.NewUser{Username: name, DisplayName: strings.ToUpper(name[:1]) + name[1:], Email: name + "@example.org", Role: role, Password: Password}, "admin", ""); err != nil {
			t.Fatal(err)
		}
		e.Accounts[role] = e.Login(name)
	}
	return e
}

// Login ouvre une session et retourne le Principal établi par le jeton.
func (e *Env) Login(name string) rbac.Principal {
	e.T.Helper()
	tok, _, err := e.Auth.Login(e.Ctx, name, Password, "192.0.2.10")
	if err != nil {
		e.T.Fatal(err)
	}
	p, err := e.Auth.Authenticate(e.Ctx, tok.Access)
	if err != nil {
		e.T.Fatal(err)
	}
	return p
}

// Edit modifie le data.xml d'un dossier puis le fait ingérer.
func (e *Env) Edit(level domain.Origin, fn func(*domain.Document)) {
	e.T.Helper()
	dir, ing := e.Dirs.PublicDir, e.PubIng
	if level == domain.OriginSecure {
		dir, ing = e.Dirs.SecureDir, e.SecIng
	}
	path := filepath.Join(dir, "data.xml")
	b, err := os.ReadFile(path)
	if err != nil {
		e.T.Fatal(err)
	}
	d, err := domain.Parse(bytes.NewReader(b), domain.DefaultLimits())
	if err != nil {
		e.T.Fatal(err)
	}
	fn(d)
	out, _ := domain.Marshal(d)
	if err := os.WriteFile(path, out, 0o660); err != nil {
		e.T.Fatal(err)
	}
	if _, err := ing.Ingest(e.Ctx, true); err != nil {
		e.T.Fatal(err)
	}
}

// AddNote ajoute une note (secure si le dossier est secure) sous l'item i.
func AddNote(i int, text string) func(*domain.Document) {
	return func(d *domain.Document) {
		d.Root.Children[i].Children = append(d.Root.Children[i].Children, &domain.Node{Name: "note", Text: text})
	}
}
