package gitbackend

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	// ErrBaseMoved : la branche a avancé depuis la version sur laquelle le
	// commit était préparé.
	ErrBaseMoved = errors.New("la branche a changé depuis la version de départ")
	// ErrNotFound : commit absent de l'historique de la branche (identique pour
	// un hash inexistant et un hash d'une autre branche : pas de fuite).
	ErrNotFound = errors.New("version introuvable")
	// ErrTagExists : l'étiquette existe déjà (les étiquettes sont immuables).
	ErrTagExists = errors.New("étiquette déjà existante")
	// ErrInvalidInput : entrée refusée avant tout appel à git.
	ErrInvalidInput = errors.New("entrée invalide")
)

// Identity est l'identité d'un auteur de commit ou d'étiquette (compte web).
type Identity struct {
	Name  string
	Email string
}

// CommitInfo décrit un commit.
type CommitInfo struct {
	Hash    string
	Parents []string
	Author  Identity
	Time    time.Time
	Message string
}

// IsMerge indique un commit de fusion.
func (c CommitInfo) IsMerge() bool { return len(c.Parents) > 1 }

// TagInfo décrit une étiquette (version nommée).
type TagInfo struct {
	Name    string
	Commit  string
	Tagger  Identity
	Time    time.Time
	Message string
}

var (
	hashRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	tagRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	emailRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,63}$`)
)

const (
	maxMessage = 4096
	maxName    = 100
	fieldSep   = "\x1f"
	recSep     = "\x1e"
	logFormat  = "%H" + "%x1f" + "%P" + "%x1f" + "%an" + "%x1f" + "%ae" + "%x1f" + "%at" + "%x1f" + "%B" + "%x1e"
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidInput, fmt.Sprintf(format, a...))
}

func checkBranch(b string) error {
	if b != BranchPublic && b != BranchSecure {
		return invalid("branche %q", b)
	}
	return nil
}

func checkHash(h string) error {
	if !hashRe.MatchString(h) {
		return invalid("identifiant de version")
	}
	return nil
}

func (i Identity) validate() error {
	n := strings.TrimSpace(i.Name)
	if n == "" || len(n) > maxName || !utf8.ValidString(n) {
		return invalid("nom d'auteur")
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' {
			return invalid("nom d'auteur")
		}
	}
	if !emailRe.MatchString(i.Email) {
		return invalid("email d'auteur")
	}
	return nil
}

func (i Identity) env(role string) []string {
	return []string{
		"GIT_" + role + "_NAME=" + strings.TrimSpace(i.Name),
		"GIT_" + role + "_EMAIL=" + i.Email,
	}
}

func checkMessage(m string) error {
	t := strings.TrimSpace(m)
	if t == "" || len(m) > maxMessage || !utf8.ValidString(m) {
		return invalid("message")
	}
	for _, r := range m {
		if (r < 0x20 && r != '\n' && r != '\t' && r != '\r') || r == 0x7f {
			return invalid("message")
		}
	}
	return nil
}

func (c *CLI) tip(ctx context.Context, branch string) (string, error) {
	return c.run(ctx, nil, "rev-parse", "--verify", "refs/heads/"+branch+"^{commit}")
}

// inHistory vérifie que hash est un commit atteignable depuis la branche.
func (c *CLI) inHistory(ctx context.Context, branch, hash string) error {
	_, err := c.run(ctx, nil, "merge-base", "--is-ancestor", hash+"^{commit}", "refs/heads/"+branch)
	if err == nil {
		return nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ErrNotFound // 1 : pas ancêtre ; 128 : objet inconnu ou pas un commit
	}
	return err
}

// Commit : voir GitBackend.
func (c *CLI) Commit(ctx context.Context, branch string, data []byte, parent, message string, author Identity) (CommitInfo, error) {
	if err := checkBranch(branch); err != nil {
		return CommitInfo{}, err
	}
	if err := checkHash(parent); err != nil {
		return CommitInfo{}, err
	}
	if err := checkMessage(message); err != nil {
		return CommitInfo{}, err
	}
	if err := author.validate(); err != nil {
		return CommitInfo{}, err
	}
	if len(data) == 0 {
		return CommitInfo{}, invalid("contenu vide")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.verify(ctx); err != nil {
		return CommitInfo{}, err
	}
	tip, err := c.tip(ctx, branch)
	if err != nil {
		return CommitInfo{}, err
	}
	if tip != parent {
		return CommitInfo{}, ErrBaseMoved
	}
	blob, err := c.run(ctx, data, "hash-object", "-w", "--stdin")
	if err != nil {
		return CommitInfo{}, err
	}
	tree, err := c.run(ctx, []byte("100644 blob "+blob+"\t"+DataFile+"\n"), "mktree")
	if err != nil {
		return CommitInfo{}, err
	}
	env := append(author.env("AUTHOR"), author.env("COMMITTER")...)
	out, err := c.execEnv(ctx, []byte(message), env, "--git-dir="+c.cfg.RepoDir, "commit-tree", tree, "-p", parent, "-F", "-")
	if err != nil {
		return CommitInfo{}, err
	}
	hash := strings.TrimSpace(string(out))
	// Compare-and-swap : n'avance que si la branche est encore sur parent.
	if _, err := c.run(ctx, nil, "update-ref", "-m", "xmlvault: commit", "refs/heads/"+branch, hash, parent); err != nil {
		if now, terr := c.tip(ctx, branch); terr == nil && now != parent {
			return CommitInfo{}, ErrBaseMoved
		}
		return CommitInfo{}, err
	}
	return c.showCommit(ctx, hash)
}

func (c *CLI) showCommit(ctx context.Context, hash string) (CommitInfo, error) {
	out, err := c.runRaw(ctx, nil, "log", "-n", "1", "--format="+logFormat, hash, "--")
	if err != nil {
		return CommitInfo{}, err
	}
	cs, err := parseLog(string(out))
	if err != nil || len(cs) != 1 {
		return CommitInfo{}, fmt.Errorf("gitbackend: lecture du commit %s: %v", hash, err)
	}
	return cs[0], nil
}

func parseLog(out string) ([]CommitInfo, error) {
	var res []CommitInfo
	for _, rec := range strings.Split(out, recSep) {
		rec = strings.TrimLeft(rec, "\n")
		if strings.TrimSpace(rec) == "" {
			continue
		}
		f := strings.SplitN(rec, fieldSep, 6)
		if len(f) != 6 {
			return nil, errors.New("format de log inattendu")
		}
		at, err := strconv.ParseInt(f[4], 10, 64)
		if err != nil {
			return nil, err
		}
		ci := CommitInfo{
			Hash:    f[0],
			Author:  Identity{Name: f[2], Email: f[3]},
			Time:    time.Unix(at, 0).UTC(),
			Message: strings.TrimRight(f[5], "\n"),
		}
		if f[1] != "" {
			ci.Parents = strings.Fields(f[1])
		}
		res = append(res, ci)
	}
	return res, nil
}

// Log : voir GitBackend. limit est borné à [1, 200].
func (c *CLI) Log(ctx context.Context, branch string, skip, limit int) ([]CommitInfo, error) {
	if err := checkBranch(branch); err != nil {
		return nil, err
	}
	if skip < 0 {
		skip = 0
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 200 {
		limit = 200
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.verify(ctx); err != nil {
		return nil, err
	}
	out, err := c.runRaw(ctx, nil, "log", "--skip="+strconv.Itoa(skip), "-n", strconv.Itoa(limit),
		"--format="+logFormat, "refs/heads/"+branch, "--")
	if err != nil {
		return nil, err
	}
	return parseLog(string(out))
}

// ReadFileAt : voir GitBackend.
func (c *CLI) ReadFileAt(ctx context.Context, branch, commit string) ([]byte, error) {
	if err := checkBranch(branch); err != nil {
		return nil, err
	}
	if err := checkHash(commit); err != nil {
		return nil, ErrNotFound // même réponse qu'un hash inconnu
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.verify(ctx); err != nil {
		return nil, err
	}
	if err := c.inHistory(ctx, branch, commit); err != nil {
		return nil, err
	}
	data, err := c.runRaw(ctx, nil, "cat-file", "blob", commit+":"+DataFile)
	if err != nil {
		return nil, ErrNotFound
	}
	return data, nil
}

func tagRef(branch, name string) string { return "refs/tags/" + branch + "/" + name }

// CreateTag : voir GitBackend.
func (c *CLI) CreateTag(ctx context.Context, branch, name, commit, message string, tagger Identity) (TagInfo, error) {
	if err := checkBranch(branch); err != nil {
		return TagInfo{}, err
	}
	if !tagRe.MatchString(name) || hashRe.MatchString(name) {
		return TagInfo{}, invalid("nom d'étiquette")
	}
	if err := checkHash(commit); err != nil {
		return TagInfo{}, ErrNotFound
	}
	if strings.TrimSpace(message) == "" {
		message = "Version " + name
	}
	if err := checkMessage(message); err != nil {
		return TagInfo{}, err
	}
	if err := tagger.validate(); err != nil {
		return TagInfo{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.verify(ctx); err != nil {
		return TagInfo{}, err
	}
	if err := c.inHistory(ctx, branch, commit); err != nil {
		return TagInfo{}, err
	}
	if c.tagExists(ctx, branch, name) {
		return TagInfo{}, ErrTagExists
	}
	if _, err := c.execEnv(ctx, []byte(message), tagger.env("COMMITTER"),
		"--git-dir="+c.cfg.RepoDir, "tag", "-a", "-F", "-", branch+"/"+name, commit); err != nil {
		if c.tagExists(ctx, branch, name) {
			return TagInfo{}, ErrTagExists
		}
		return TagInfo{}, err
	}
	tags, err := c.listTags(ctx, branch)
	if err != nil {
		return TagInfo{}, err
	}
	for _, t := range tags {
		if t.Name == name {
			return t, nil
		}
	}
	return TagInfo{}, errors.New("gitbackend: étiquette créée mais introuvable")
}

func (c *CLI) tagExists(ctx context.Context, branch, name string) bool {
	_, err := c.run(ctx, nil, "show-ref", "--verify", "--quiet", tagRef(branch, name))
	return err == nil
}

// ListTags : voir GitBackend.
func (c *CLI) ListTags(ctx context.Context, branch string) ([]TagInfo, error) {
	if err := checkBranch(branch); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.verify(ctx); err != nil {
		return nil, err
	}
	return c.listTags(ctx, branch)
}

func (c *CLI) listTags(ctx context.Context, branch string) ([]TagInfo, error) {
	prefix := "refs/tags/" + branch + "/"
	format := "%(refname)%1f%(*objectname)%1f%(taggername)%1f%(taggeremail)%1f%(taggerdate:unix)%1f%(contents)%1e"
	out, err := c.runRaw(ctx, nil, "for-each-ref", "--sort=-taggerdate", "--format="+format, prefix)
	if err != nil {
		return nil, err
	}
	var res []TagInfo
	for _, rec := range strings.Split(string(out), recSep) {
		rec = strings.TrimLeft(rec, "\n")
		if strings.TrimSpace(rec) == "" {
			continue
		}
		f := strings.SplitN(rec, fieldSep, 6)
		if len(f) != 6 || !strings.HasPrefix(f[0], prefix) {
			continue
		}
		name := strings.TrimPrefix(f[0], prefix)
		if !tagRe.MatchString(name) || !hashRe.MatchString(f[1]) {
			continue // étiquette légère ou nom inattendu : ignorée
		}
		at, _ := strconv.ParseInt(f[4], 10, 64)
		res = append(res, TagInfo{
			Name:    name,
			Commit:  f[1],
			Tagger:  Identity{Name: f[2], Email: strings.Trim(f[3], "<>")},
			Time:    time.Unix(at, 0).UTC(),
			Message: strings.TrimSpace(f[5]),
		})
	}
	return res, nil
}
