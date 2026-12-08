// Package gitbackend encapsule git (binaire, via os/exec) : un dépôt bare,
// deux branches permanentes et deux worktrees verrouillés, chacun lié à une
// seule branche pour toute la vie du serveur.
package gitbackend

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Branches permanentes. Ce sont les seules valeurs jamais passées à git.
const (
	BranchPublic = "public"
	BranchSecure = "secure"
	DataFile     = "data.xml"
)

var (
	// ErrBranchDrift signale qu'un worktree n'est plus conforme (HEAD déplacé,
	// détaché, supprimé, déverrouillé, ou worktree supplémentaire).
	ErrBranchDrift = errors.New("dérive des worktrees : liaison dossier/branche rompue")
	// ErrNotInitialized signale l'absence du dépôt.
	ErrNotInitialized = errors.New("dépôt non initialisé")
)

// GitBackend est l'interface exposée au reste du serveur.
type GitBackend interface {
	// Init crée le dépôt et les worktrees à partir de initialData (le data.xml
	// de départ, obligatoire, déjà validé par l'appelant). Idempotent : si le
	// dépôt existe, il est seulement vérifié.
	Init(ctx context.Context, initialData []byte) error
	// Verify contrôle que chaque dossier est lié à sa branche et à elle seule.
	Verify(ctx context.Context) error
	// ReadFile lit data.xml au sommet de la branche (dépôt bare, jamais le
	// worktree) et retourne son contenu exact et l'identifiant du commit.
	// branch doit valoir BranchPublic ou BranchSecure.
	ReadFile(ctx context.Context, branch string) (data []byte, commit string, err error)

	// Commit crée un commit de data sur branch, dont le parent doit être le
	// sommet actuel (parent), sans toucher au worktree. Si la branche a
	// avancé : ErrBaseMoved.
	Commit(ctx context.Context, branch string, data []byte, parent, message string, author Identity) (CommitInfo, error)
	// Log liste les commits de la branche, du plus récent au plus ancien.
	Log(ctx context.Context, branch string, skip, limit int) ([]CommitInfo, error)
	// ReadFileAt lit data.xml tel qu'à un commit de l'historique de la
	// branche. Tout autre hash (inconnu, d'une autre branche) : ErrNotFound.
	ReadFileAt(ctx context.Context, branch, commit string) ([]byte, error)
	// CreateTag pose une étiquette annotée et immuable sur un commit de la branche.
	CreateTag(ctx context.Context, branch, name, commit, message string, tagger Identity) (TagInfo, error)
	// ListTags liste les étiquettes de la branche, la plus récente d'abord.
	ListTags(ctx context.Context, branch string) ([]TagInfo, error)
}

// Config décrit l'emplacement du dépôt et des worktrees (chemins absolus).
type Config struct {
	RepoDir   string
	PublicDir string
	SecureDir string
	GitBin    string        // défaut : "git"
	Timeout   time.Duration // par commande git ; défaut : 30 s
	// OnViolation est appelé à chaque dérive détectée (arrêt + alerte admin).
	OnViolation func(error)
}

// CLI implémente GitBackend avec le binaire git.
type CLI struct {
	cfg Config
	mu  sync.Mutex
}

var _ GitBackend = (*CLI)(nil)

// New valide la configuration.
func New(cfg Config) (*CLI, error) {
	paths := []string{cfg.RepoDir, cfg.PublicDir, cfg.SecureDir}
	for i, p := range paths {
		if p == "" || !filepath.IsAbs(p) {
			return nil, fmt.Errorf("gitbackend: chemin absolu requis (%q)", p)
		}
		paths[i] = filepath.Clean(p)
	}
	for i := range paths {
		for j := range paths {
			if i != j && within(paths[i], paths[j]) {
				return nil, fmt.Errorf("gitbackend: %q et %q ne doivent ni coïncider ni s'imbriquer", paths[i], paths[j])
			}
		}
	}
	cfg.RepoDir, cfg.PublicDir, cfg.SecureDir = paths[0], paths[1], paths[2]
	if cfg.GitBin == "" {
		cfg.GitBin = "git"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	return &CLI{cfg: cfg}, nil
}

// within indique si a == b ou si a est dans b.
func within(a, b string) bool {
	rel, err := filepath.Rel(b, a)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// exec lance git avec un environnement assaini. args est toujours une tranche
// construite par ce package : aucune entrée externe n'y est concaténée.
func (c *CLI) exec(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	return c.execEnv(ctx, stdin, nil, args...)
}

// execEnv ajoute des variables d'environnement (identités auteur/tagueur) ;
// les dernières valeurs l'emportent sur celles par défaut.
func (c *CLI) execEnv(ctx context.Context, stdin []byte, extraEnv []string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	full := append([]string{"-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never"}, args...)
	cmd := exec.CommandContext(ctx, c.cfg.GitBin, full...)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=/nonexistent",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"LC_ALL=C",
		"GIT_AUTHOR_NAME=XMLVault", "GIT_AUTHOR_EMAIL=xmlvault@localhost",
		"GIT_COMMITTER_NAME=XMLVault", "GIT_COMMITTER_EMAIL=xmlvault@localhost",
	}
	cmd.Env = append(cmd.Env, extraEnv...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("git %s: %w", args[0], ctx.Err())
		}
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// runRaw lance git sur le dépôt bare (--git-dir explicite) et rend la sortie brute.
func (c *CLI) runRaw(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	return c.exec(ctx, stdin, append([]string{"--git-dir=" + c.cfg.RepoDir}, args...)...)
}

// run est runRaw dont la sortie est rognée (identifiants, listes).
func (c *CLI) run(ctx context.Context, stdin []byte, args ...string) (string, error) {
	out, err := c.runRaw(ctx, stdin, args...)
	return strings.TrimSpace(string(out)), err
}

func (c *CLI) repoExists() bool {
	_, err := os.Stat(filepath.Join(c.cfg.RepoDir, "HEAD"))
	return err == nil
}

// Init : voir GitBackend.
func (c *CLI) Init(ctx context.Context, initialData []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(bytes.TrimSpace(initialData)) == 0 {
		return errors.New("gitbackend: data.xml initial obligatoire")
	}
	if c.repoExists() {
		return c.verify(ctx)
	}
	if entries, err := os.ReadDir(c.cfg.RepoDir); err == nil && len(entries) > 0 {
		return fmt.Errorf("gitbackend: %s existe, n'est pas un dépôt et n'est pas vide", c.cfg.RepoDir)
	}

	if err := os.MkdirAll(c.cfg.RepoDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(c.cfg.RepoDir, 0o700); err != nil {
		return err
	}
	if _, err := c.exec(ctx, nil, "init", "--bare", "--initial-branch="+BranchPublic, c.cfg.RepoDir); err != nil {
		return err
	}

	// Commit initial construit sans worktree : blob → arbre → commit.
	blob, err := c.run(ctx, initialData, "hash-object", "-w", "--stdin")
	if err != nil {
		return err
	}
	tree, err := c.run(ctx, []byte("100644 blob "+blob+"\t"+DataFile+"\n"), "mktree")
	if err != nil {
		return err
	}
	commit, err := c.run(ctx, nil, "commit-tree", tree, "-m", "Initialisation du dépôt XMLVault")
	if err != nil {
		return err
	}
	for _, b := range []string{BranchPublic, BranchSecure} {
		if _, err := c.run(ctx, nil, "update-ref", "refs/heads/"+b, commit); err != nil {
			return err
		}
	}

	for _, wt := range []struct{ dir, branch string }{
		{c.cfg.PublicDir, BranchPublic},
		{c.cfg.SecureDir, BranchSecure},
	} {
		if err := os.MkdirAll(filepath.Dir(wt.dir), 0o750); err != nil {
			return err
		}
		if _, err := c.run(ctx, nil, "worktree", "add", wt.dir, wt.branch); err != nil {
			return err
		}
		if _, err := c.run(ctx, nil, "worktree", "lock", "--reason", "xmlvault: dossier lié à la branche "+wt.branch, wt.dir); err != nil {
			return err
		}
	}
	return c.verify(ctx)
}

// Verify : voir GitBackend.
func (c *CLI) Verify(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.verify(ctx)
}

// ReadFile : voir GitBackend. Le garde-fou est vérifié avant la lecture.
func (c *CLI) ReadFile(ctx context.Context, branch string) ([]byte, string, error) {
	if branch != BranchPublic && branch != BranchSecure {
		return nil, "", fmt.Errorf("gitbackend: branche inconnue %q", branch)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.verify(ctx); err != nil {
		return nil, "", err
	}
	commit, err := c.run(ctx, nil, "rev-parse", "--verify", "refs/heads/"+branch+"^{commit}")
	if err != nil {
		return nil, "", err
	}
	data, err := c.runRaw(ctx, nil, "cat-file", "blob", commit+":"+DataFile)
	if err != nil {
		return nil, "", err
	}
	return data, commit, nil
}

type worktreeInfo struct {
	branch   string // "refs/heads/x", ou "" si détaché
	detached bool
	locked   bool
	prunable bool
	bare     bool
}

func (c *CLI) verify(ctx context.Context) error {
	if !c.repoExists() {
		return ErrNotInitialized
	}
	out, err := c.run(ctx, nil, "worktree", "list", "--porcelain")
	if err != nil {
		return err
	}
	found := parseWorktrees(out)

	want := map[string]string{
		resolve(c.cfg.PublicDir): "refs/heads/" + BranchPublic,
		resolve(c.cfg.SecureDir): "refs/heads/" + BranchSecure,
	}
	for path, wi := range found {
		if wi.bare {
			continue
		}
		if _, ok := want[path]; !ok {
			return c.violation("worktree inattendu %q", path)
		}
	}
	for path, branch := range want {
		wi, ok := found[path]
		switch {
		case !ok:
			return c.violation("worktree manquant %q", path)
		case wi.prunable:
			return c.violation("worktree %q introuvable sur disque", path)
		case wi.detached || wi.branch != branch:
			return c.violation("worktree %q n'est plus sur %s", path, branch)
		case !wi.locked:
			return c.violation("worktree %q n'est plus verrouillé", path)
		}
		if fi, err := os.Stat(path); err != nil || !fi.IsDir() {
			return c.violation("dossier %q absent", path)
		}
	}
	return nil
}

func (c *CLI) violation(format string, args ...any) error {
	err := fmt.Errorf("%w: %s", ErrBranchDrift, fmt.Sprintf(format, args...))
	if c.cfg.OnViolation != nil {
		c.cfg.OnViolation(err)
	}
	return err
}

func parseWorktrees(porcelain string) map[string]worktreeInfo {
	res := map[string]worktreeInfo{}
	for _, rec := range strings.Split(strings.TrimSpace(porcelain), "\n\n") {
		var path string
		var wi worktreeInfo
		for _, line := range strings.Split(rec, "\n") {
			key, val, _ := strings.Cut(line, " ")
			switch key {
			case "worktree":
				path = val
			case "branch":
				wi.branch = val
			case "detached":
				wi.detached = true
			case "locked":
				wi.locked = true
			case "prunable":
				wi.prunable = true
			case "bare":
				wi.bare = true
			}
		}
		if path != "" {
			res[path] = wi
		}
	}
	return res
}

// resolve normalise un chemin comme git (liens symboliques du dossier parent
// résolus ; le dernier élément peut ne pas exister).
func resolve(p string) string {
	parent, err := filepath.EvalSymlinks(filepath.Dir(p))
	if err != nil {
		return filepath.Clean(p)
	}
	return filepath.Join(parent, filepath.Base(p))
}
