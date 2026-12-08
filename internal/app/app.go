// Package app assemble le serveur : dépôt et worktrees, base SQLite, clé de
// signature, chaînes d'ingestion et watchers, orchestrateur, services, API
// et interface web.
package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xmlvault/xmlvault/internal/api"
	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/auth"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/domain/xsd"
	"github.com/xmlvault/xmlvault/internal/drawio"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
	"github.com/xmlvault/xmlvault/internal/ingest"
	"github.com/xmlvault/xmlvault/internal/orchestrator"
	"github.com/xmlvault/xmlvault/internal/serviceadmin"
	"github.com/xmlvault/xmlvault/internal/servicepublic"
	"github.com/xmlvault/xmlvault/internal/servicesecure"
	"github.com/xmlvault/xmlvault/internal/store"
	"github.com/xmlvault/xmlvault/internal/versions"
	"github.com/xmlvault/xmlvault/internal/watcher"
	"github.com/xmlvault/xmlvault/internal/web"
)

// Config est la configuration du serveur.
type Config struct {
	DataDir string // racine : vault.git, work/{public,secure}, state/

	Listen         string // ex. ":8443"
	TLSCert        string
	TLSKey         string
	AllowPlainHTTP bool   // seulement derrière un proxy TLS : les cookies restent Secure
	Origin         string // origine publique attendue (ex. https://vault.exemple.org)
	TrustProxy     bool
	DrawioURL      string // serveur draw.io intégré à l'interface web (format drawio seulement)

	// Format du fichier des dossiers de travail : FormatXML (data.xml, défaut)
	// ou FormatDrawio (diagramme.drawio).
	Format     string
	SchemaPath string // XSD métier (importe vault.xsd, fourni par le serveur) ; facultatif en draw.io
	SeedPath   string // fichier initial (au format choisi), utilisé seulement à la création du dépôt

	AutoCommit   time.Duration // 0 : désactivé
	Debounce     time.Duration
	Rescan       time.Duration
	SyncInterval time.Duration

	// Groupes OS des dossiers de travail (nom ou gid) : vide = groupe
	// inchangé. Le compte du serveur doit appartenir aux deux groupes.
	PublicGroup string
	SecureGroup string

	BootstrapAdmin        string // premier admin, créé seulement si aucun compte n'existe
	BootstrapPasswordFile string

	Logf func(format string, args ...any)
}

// Formats de fichier des dossiers de travail.
const (
	FormatXML    = "xml"
	FormatDrawio = "drawio"
)

// format décrit le fichier des dossiers de travail.
type format struct {
	codec  ingest.Codec
	file   string
	limits domain.Limits
}

func formatOf(name string) (format, error) {
	switch name {
	case "", FormatXML:
		return format{codec: ingest.XMLCodec{}, file: "data.xml", limits: domain.DefaultLimits()}, nil
	case FormatDrawio:
		return format{codec: drawio.Codec{}, file: DrawioFile, limits: drawio.Limits(domain.DefaultLimits())}, nil
	}
	return format{}, fmt.Errorf("app: format %q inconnu (xml ou drawio)", name)
}

// DrawioFile est le nom du fichier des dossiers de travail en format draw.io.
const DrawioFile = "diagramme.drawio"

// Paths dérive les emplacements de DataDir.
type Paths struct {
	Repo, Public, Secure, State, DB, Key, Schema string
}

func (c Config) Paths() Paths {
	d := c.DataDir
	st := filepath.Join(d, "state")
	return Paths{
		Repo: filepath.Join(d, "vault.git"), Public: filepath.Join(d, "work", "public"), Secure: filepath.Join(d, "work", "secure"),
		State: st, DB: filepath.Join(st, "xmlvault.db"), Key: filepath.Join(st, "signing.key"), Schema: filepath.Join(st, "schema"),
	}
}

// App est le serveur assemblé.
type App struct {
	cfg     Config
	paths   Paths
	git     *gitbackend.CLI
	db      *store.DB
	fmt     format
	val     xsd.Validator
	xsdv    *xsd.Libxml2Validator // nil sans schéma
	orch    *orchestrator.Orchestrator
	pub     *ingest.Service
	sec     *ingest.Service
	handler http.Handler
	mon     *monitor
	stop    context.CancelCauseFunc
}

// ErrBranchViolation : un worktree a quitté sa branche ; le serveur s'arrête.
var ErrBranchViolation = errors.New("app: garde-fou de branche déclenché, arrêt du serveur")

// New prépare tout sans rien démarrer.
func New(ctx context.Context, cfg Config) (*App, error) {
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	if cfg.DataDir == "" || !filepath.IsAbs(cfg.DataDir) {
		return nil, errors.New("app: DataDir absolu requis")
	}
	f, err := formatOf(cfg.Format)
	if err != nil {
		return nil, err
	}
	if cfg.SchemaPath == "" && f.codec.Canonical() {
		return nil, errors.New("app: schéma XSD requis (format xml)")
	}
	a := &App{cfg: cfg, paths: cfg.Paths(), mon: newMonitor(), fmt: f, val: xsd.None{}}
	p := a.paths
	if err := os.MkdirAll(p.State, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(p.State, 0o700); err != nil {
		return nil, err
	}

	if cfg.SchemaPath != "" {
		if a.xsdv, err = loadSchema(cfg.SchemaPath, p.Schema); err != nil {
			return nil, err
		}
		a.val = a.xsdv
	}
	if cfg.Format == FormatDrawio {
		dv := drawio.Validator{Limits: f.limits}
		if a.xsdv != nil {
			dv.Next = a.xsdv
		}
		a.val = dv
	}

	a.git, err = gitbackend.New(gitbackend.Config{RepoDir: p.Repo, PublicDir: p.Public, SecureDir: p.Secure,
		OnViolation: func(err error) {
			cfg.Logf("ALERTE : %v", err)
			if a.db != nil {
				a.db.Audit().Record(audit.Event{Actor: "system", Action: "branch_violation", Level: "system", Detail: err.Error()})
			}
			if a.stop != nil {
				a.stop(ErrBranchViolation)
			}
		}})
	if err != nil {
		return nil, err
	}
	if err := a.initRepo(ctx); err != nil {
		return nil, err
	}
	if err := a.ensureFiles(ctx); err != nil {
		return nil, err
	}
	if err := enforcePermissions(p, f.file, cfg.PublicGroup, cfg.SecureGroup); err != nil {
		return nil, err
	}
	if a.db, err = store.Open(p.DB); err != nil {
		return nil, err
	}
	key, err := loadKey(p.Key)
	if err != nil {
		return nil, err
	}
	logger := a.db.Audit()

	mk := func(level domain.Origin, dir, branch string, hook func(gitbackend.CommitInfo)) (*ingest.Service, error) {
		return ingest.New(ingest.Config{Level: level, Dir: dir, FileName: f.file, Codec: f.codec, Limits: f.limits,
			Branch: branch, Git: a.git, Validator: a.val, Audit: logger, OnCommit: hook})
	}
	if a.pub, err = mk(domain.OriginPublic, p.Public, gitbackend.BranchPublic, func(gitbackend.CommitInfo) { a.orch.Trigger() }); err != nil {
		return nil, err
	}
	if a.sec, err = mk(domain.OriginSecure, p.Secure, gitbackend.BranchSecure, nil); err != nil {
		return nil, err
	}
	if a.orch, err = orchestrator.New(orchestrator.Config{Git: a.git, Validator: a.val, Secure: a.sec, Conflicts: a.db.Conflicts(), Limits: f.limits,
		Audit: logger, Interval: cfg.SyncInterval, OnError: func(err error) { cfg.Logf("synchronisation : %v", err) }}); err != nil {
		return nil, err
	}
	authSvc, err := auth.New(auth.Config{Store: a.db.Accounts(), SigningKey: key, Audit: logger})
	if err != nil {
		return nil, err
	}
	if err := a.bootstrap(ctx, authSvc); err != nil {
		return nil, err
	}
	pubVer, err := versions.New(a.git, gitbackend.BranchPublic)
	if err != nil {
		return nil, err
	}
	secVer, err := versions.New(a.git, gitbackend.BranchSecure)
	if err != nil {
		return nil, err
	}
	pubVer.WithLimits(f.limits)
	secVer.WithLimits(f.limits)
	pubSvc, err := servicepublic.New(a.pub, pubVer, logger)
	if err != nil {
		return nil, err
	}
	secSvc, err := servicesecure.New(a.sec, secVer, a.orch, logger)
	if err != nil {
		return nil, err
	}
	adminSvc, err := serviceadmin.New(serviceadmin.Config{Orchestrator: a.orch, Conflicts: a.db.Conflicts(), Auth: authSvc, Audit: logger, System: a.mon,
		Render: func(internal []byte) ([]byte, error) {
			d, err := domain.Parse(bytes.NewReader(internal), a.fmt.limits)
			if err != nil {
				return nil, err
			}
			return a.fmt.codec.Encode(d)
		}})
	if err != nil {
		return nil, err
	}
	// L'éditeur draw.io n'a de sens que pour des diagrammes.
	drawioURL := cfg.DrawioURL
	if drawioURL != "" && a.fmt.file != DrawioFile {
		cfg.Logf("app: -drawio-url ignoré : le dépôt n'est pas au format drawio")
		drawioURL = ""
	}
	a.handler, err = api.New(api.Config{Auth: authSvc, Public: pubSvc, Secure: secSvc, Admin: adminSvc, Web: web.Handler(),
		TrustProxy: cfg.TrustProxy, Origin: cfg.Origin, Logf: cfg.Logf, Audit: logger, DrawioURL: drawioURL})
	if err != nil {
		return nil, err
	}
	return a, nil
}

// Handler est le gestionnaire HTTP (tests).
func (a *App) Handler() http.Handler { return a.handler }

// Close libère les ressources.
func (a *App) Close() {
	if a.db != nil {
		a.db.Close()
	}
	if a.xsdv != nil {
		a.xsdv.Close()
	}
}

// loadSchema copie le schéma métier à côté du vault.xsd du serveur (dans
// state/, hors d'atteinte des utilisateurs), puis le compile.
func loadSchema(src, dir string) (*xsd.Libxml2Validator, error) {
	b, err := os.ReadFile(src)
	if err != nil {
		return nil, fmt.Errorf("app: schéma : %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	main := filepath.Join(dir, "schema.xsd")
	if err := os.WriteFile(main, b, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "vault.xsd"), xsd.VaultXSD, 0o600); err != nil {
		return nil, err
	}
	v, err := xsd.NewLibxml2ValidatorFile(main)
	if err != nil {
		return nil, fmt.Errorf("app: schéma invalide : %w", err)
	}
	return v, nil
}

// initRepo crée le dépôt depuis le fichier initial, ou vérifie l'existant.
func (a *App) initRepo(ctx context.Context) error {
	formatFile := filepath.Join(a.paths.State, "format")
	name := a.cfg.Format
	if name == "" {
		name = FormatXML
	}
	if _, err := os.Stat(a.paths.Repo); err == nil {
		// format enregistré à la création ; absent : dépôt antérieur, en XML
		have := FormatXML
		if b, err := os.ReadFile(formatFile); err == nil {
			have = strings.TrimSpace(string(b))
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if have != name {
			return fmt.Errorf("app: le dépôt est au format %q, pas %q (le format ne change pas après la création)", have, name)
		}
		return a.git.Verify(ctx)
	}
	if a.cfg.SeedPath == "" {
		return errors.New("app: dépôt absent et aucun fichier initial fourni (-seed)")
	}
	raw, err := os.ReadFile(a.cfg.SeedPath)
	if err != nil {
		return fmt.Errorf("app: fichier initial : %w", err)
	}
	d, err := a.fmt.codec.Decode(raw, a.fmt.limits)
	if err != nil {
		return fmt.Errorf("app: fichier initial : %w", err)
	}
	if _, err := a.fmt.codec.Prepare(d, nil, nil, domain.OriginPublic, domain.NewUUID); err != nil {
		return fmt.Errorf("app: fichier initial : %w", err)
	}
	seed, err := domain.Marshal(d)
	if err != nil {
		return err
	}
	if err := a.val.Validate(seed); err != nil {
		return fmt.Errorf("app: fichier initial non conforme au schéma : %w", err)
	}
	if err := os.WriteFile(formatFile, []byte(name+"\n"), 0o600); err != nil {
		return err
	}
	if err := a.git.Init(ctx, seed); err != nil {
		return err
	}
	if a.fmt.file != gitbackend.DataFile {
		// git a extrait la forme interne dans chaque dossier : elle n'est pas
		// le fichier de travail de ce format (ensureFiles l'écrit).
		for _, dir := range []string{a.paths.Public, a.paths.Secure} {
			if err := os.Remove(filepath.Join(dir, gitbackend.DataFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// ensureFiles écrit, depuis sa branche, le fichier de travail d'un dossier
// qui n'en a pas (premier démarrage dans un format non canonique, ou fichier
// supprimé pendant l'arrêt).
func (a *App) ensureFiles(ctx context.Context) error {
	for _, lv := range []struct{ dir, branch string }{{a.paths.Public, gitbackend.BranchPublic}, {a.paths.Secure, gitbackend.BranchSecure}} {
		path := filepath.Join(lv.dir, a.fmt.file)
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		data, _, err := a.git.ReadFile(ctx, lv.branch)
		if err != nil {
			return err
		}
		d, err := domain.Parse(bytes.NewReader(data), a.fmt.limits)
		if err != nil {
			return fmt.Errorf("app: branche %s illisible : %w", lv.branch, err)
		}
		out, err := a.fmt.codec.Encode(d)
		if err != nil {
			return fmt.Errorf("app: branche %s : %w", lv.branch, err)
		}
		if err := ingest.WriteAtomic(lv.dir, a.fmt.file, out, 0o660); err != nil {
			return err
		}
	}
	return nil
}

// enforcePermissions applique le modèle d'accès :
//   - le dépôt et state/ ne sont accessibles qu'au serveur (0700) ;
//   - work/ est traversable sans être listable (0711) ;
//   - chaque dossier de travail et son fichier (data.xml, diagramme.drawio)
//     ne sont jamais accessibles aux « autres ». Avec un groupe
//     (vault-public, vault-secure), le dossier lui appartient en 2770
//     (setgid : les fichiers écrits héritent du groupe) et le fichier en 0660.
func enforcePermissions(p Paths, file, publicGroup, secureGroup string) error {
	for _, dir := range []string{p.Repo, p.State} {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("app: permissions de %s : %w", dir, err)
		}
	}
	// work/ peut appartenir à root quand les dossiers de travail sont des
	// points de montage (conteneur) : les utilisateurs passent alors par les
	// montages de l'hôte, et seul ce cas est toléré.
	if err := os.Chmod(filepath.Dir(p.Public), 0o711); err != nil && !errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("app: permissions de work/ : %w", err)
	}
	for _, lv := range []struct{ dir, group string }{{p.Public, publicGroup}, {p.Secure, secureGroup}} {
		gid := -1
		if lv.group != "" {
			var err error
			if gid, err = lookupGroup(lv.group); err != nil {
				return err
			}
		}
		for i, path := range []string{lv.dir, filepath.Join(lv.dir, file)} {
			st, err := os.Lstat(path)
			if err != nil {
				return fmt.Errorf("app: %w", err)
			}
			if st.Mode()&fs.ModeSymlink != 0 {
				return fmt.Errorf("app: %s est un lien symbolique", path)
			}
			perm := st.Mode().Perm() &^ 0o007
			if gid >= 0 {
				// Un fichier déposé par un utilisateur (SFTP, partage, éditeur
				// qui enregistre par renommage) lui appartient : le serveur ne
				// peut pas en changer le groupe, et n'a rien à faire s'il est
				// déjà le bon. On ne tente donc lchown qu'en cas d'écart.
				if fileGid(st) != gid {
					if err := os.Lchown(path, -1, gid); err != nil {
						return fmt.Errorf("app: groupe %s sur %s (le serveur doit être membre du groupe) : %w", lv.group, path, err)
					}
				}
				perm = 0o660
				if i == 0 {
					perm = 0o770 | fs.ModeSetgid
				}
			}
			if cur := st.Mode() & (fs.ModePerm | fs.ModeSetgid); cur != perm {
				if err := os.Chmod(path, perm); err != nil {
					return fmt.Errorf("app: permissions de %s : %w", path, err)
				}
			}
		}
	}
	return nil
}

// fileGid renvoie le groupe propriétaire, ou -1 s'il est inconnu (ce qui
// force la tentative de lchown).
func fileGid(st fs.FileInfo) int {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Gid)
	}
	return -1
}

// lookupGroup accepte un nom de groupe ou un gid numérique.
func lookupGroup(g string) (int, error) {
	if n, err := strconv.Atoi(g); err == nil && n >= 0 {
		return n, nil
	}
	grp, err := user.LookupGroup(g)
	if err != nil {
		return 0, fmt.Errorf("app: groupe %q : %w", g, err)
	}
	return strconv.Atoi(grp.Gid)
}

// loadKey lit la clé de signature, ou la crée (32 octets, 0600).
func loadKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		b = make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(b); err != nil {
			f.Close()
			return nil, err
		}
		return b, f.Close()
	}
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("app: %s ne doit être lisible que par le serveur (0600)", path)
	}
	if len(b) < 32 {
		return nil, fmt.Errorf("app: %s : clé trop courte", path)
	}
	return b, nil
}

func (a *App) bootstrap(ctx context.Context, s *auth.Service) error {
	if a.cfg.BootstrapAdmin == "" {
		if n, err := a.db.Accounts().CountUsers(ctx); err == nil && n == 0 {
			a.cfg.Logf("aucun compte : définir le premier administrateur (-bootstrap-admin et -bootstrap-password-file)")
		}
		return nil
	}
	pw, err := os.ReadFile(a.cfg.BootstrapPasswordFile)
	if err != nil {
		return fmt.Errorf("app: mot de passe du premier admin : %w", err)
	}
	_, err = s.Bootstrap(ctx, a.cfg.BootstrapAdmin, string(bytes.TrimRight(pw, "\r\n")))
	if errors.Is(err, auth.ErrAlreadyBootstrapped) {
		return nil
	}
	if err == nil {
		a.cfg.Logf("premier administrateur %q créé", a.cfg.BootstrapAdmin)
	}
	return err
}

// Run démarre watchers, orchestrateur et serveur HTTP, jusqu'à l'annulation
// de ctx ou un arrêt de sécurité (ErrBranchViolation).
func (a *App) Run(ctx context.Context) error {
	ctx, stop := context.WithCancelCause(ctx)
	a.stop = stop
	defer stop(nil)

	var wg sync.WaitGroup
	for _, lv := range []struct {
		name string
		svc  *ingest.Service
	}{{"public", a.pub}, {"secure", a.sec}} {
		var h watcher.Handler = lv.svc
		if a.cfg.AutoCommit > 0 {
			ac, err := ingest.NewAutoCommitter(lv.svc, a.cfg.AutoCommit,
				gitbackend.Identity{Name: "auto-commit " + lv.name, Email: "auto-commit@xmlvault.invalid"},
				func(err error) { a.cfg.Logf("auto-commit %s : %v", lv.name, err) })
			if err != nil {
				return err
			}
			h = ac
		}
		h = a.mon.wrap(lv.name, h)
		w, err := watcher.New(watcher.Config{Dir: lv.svc.Dir(), File: a.fmt.file, Handler: h, Debounce: a.cfg.Debounce, Rescan: a.cfg.Rescan,
			OnError: func(err error) { a.mon.fail(lv.name, err); a.cfg.Logf("watcher %s : %v", lv.name, err) }})
		if err != nil {
			return err
		}
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			for ctx.Err() == nil {
				a.mon.running(name, true)
				err := w.Run(ctx)
				a.mon.running(name, false)
				if err != nil && ctx.Err() == nil {
					a.mon.fail(name, err)
					a.cfg.Logf("watcher %s arrêté : %v ; relance dans 10 s", name, err)
					select {
					case <-ctx.Done():
					case <-time.After(10 * time.Second):
					}
				}
			}
		}(lv.name)
	}
	wg.Add(1)
	go func() { defer wg.Done(); a.orch.Run(ctx) }()

	srv := &http.Server{Addr: a.cfg.Listen, Handler: a.handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second,
		WriteTimeout: 120 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10,
		ErrorLog: log.New(logWriter{a.cfg.Logf}, "", 0)}
	errc := make(chan error, 1)
	go func() {
		var err error
		switch {
		case a.cfg.TLSCert != "" && a.cfg.TLSKey != "":
			err = srv.ListenAndServeTLS(a.cfg.TLSCert, a.cfg.TLSKey)
		case a.cfg.AllowPlainHTTP:
			a.cfg.Logf("HTTP sans TLS : à n'utiliser que derrière un proxy TLS (les cookies sont Secure)")
			err = srv.ListenAndServe()
		default:
			err = errors.New("app: certificat TLS requis (ou -allow-plain-http derrière un proxy TLS)")
		}
		errc <- err
	}()
	a.cfg.Logf("XMLVault à l'écoute sur %s", a.cfg.Listen)

	var runErr error
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			runErr = err
		}
		stop(err)
	}
	sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	srv.Shutdown(sctx)
	wg.Wait()
	if cause := context.Cause(ctx); errors.Is(cause, ErrBranchViolation) {
		return cause
	}
	return runErr
}

type logWriter struct{ logf func(string, ...any) }

func (w logWriter) Write(b []byte) (int, error) {
	w.logf("%s", bytes.TrimRight(b, "\n"))
	return len(b), nil
}

// --- État des watchers ---------------------------------------------------

type monitor struct {
	mu sync.Mutex
	st map[string]*serviceadmin.WatcherState
}

func newMonitor() *monitor {
	return &monitor{st: map[string]*serviceadmin.WatcherState{
		"public": {Level: "public"}, "secure": {Level: "secure"},
	}}
}

func (m *monitor) Watchers() []serviceadmin.WatcherState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return []serviceadmin.WatcherState{*m.st["public"], *m.st["secure"]}
}

func (m *monitor) running(level string, on bool) {
	m.mu.Lock()
	m.st[level].Running = on
	m.mu.Unlock()
}

func (m *monitor) fail(level string, err error) {
	m.mu.Lock()
	m.st[level].LastError, m.st[level].ErrorAt = err.Error(), time.Now()
	m.mu.Unlock()
}

type monitored struct {
	m     *monitor
	level string
	h     watcher.Handler
}

func (m *monitor) wrap(level string, h watcher.Handler) watcher.Handler {
	return monitored{m: m, level: level, h: h}
}

func (h monitored) Ingest(ctx context.Context, final bool) (bool, error) {
	retry, err := h.h.Ingest(ctx, final)
	h.m.mu.Lock()
	st := h.m.st[h.level]
	st.Runs++
	st.LastRun = time.Now()
	if err != nil {
		st.LastError, st.ErrorAt = err.Error(), st.LastRun
	}
	h.m.mu.Unlock()
	return retry, err
}
