package gitbackend

import (
	"context"
	"fmt"
	"strings"
)

// Merger est l'interface réservée à l'orchestrateur : seul composant autorisé
// à fusionner. Elle n'offre qu'une direction (public vers secure) : aucune
// opération ne permet d'écrire sur la branche public à partir de secure.
type Merger interface {
	ReadFile(ctx context.Context, branch string) (data []byte, commit string, err error)
	ReadFileAt(ctx context.Context, branch, commit string) ([]byte, error)
	// MergeBase retourne le dernier commit public déjà intégré dans secure.
	MergeBase(ctx context.Context) (string, error)
	// IsMerged indique si le commit public est déjà intégré dans secure.
	IsMerged(ctx context.Context, publicCommit string) (bool, error)
	// MergePublicIntoSecure crée sur secure un commit de fusion à deux parents
	// (secureTip, publicTip) dont le contenu est data. ErrBaseMoved si secure a
	// avancé ; ErrNotFound si publicTip n'est pas dans l'historique de public.
	MergePublicIntoSecure(ctx context.Context, data []byte, secureTip, publicTip, message string, author Identity) (CommitInfo, error)
}

var _ Merger = (*CLI)(nil)

// MergeBase : voir Merger.
func (c *CLI) MergeBase(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.verify(ctx); err != nil {
		return "", err
	}
	out, err := c.run(ctx, nil, "merge-base", "refs/heads/"+BranchPublic, "refs/heads/"+BranchSecure)
	if err != nil {
		return "", err
	}
	if !hashRe.MatchString(out) {
		return "", fmt.Errorf("gitbackend: base de fusion inattendue %q", out)
	}
	return out, nil
}

// IsMerged : voir Merger.
func (c *CLI) IsMerged(ctx context.Context, publicCommit string) (bool, error) {
	if err := checkHash(publicCommit); err != nil {
		return false, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.verify(ctx); err != nil {
		return false, err
	}
	if err := c.inHistory(ctx, BranchPublic, publicCommit); err != nil {
		return false, err
	}
	if err := c.inHistory(ctx, BranchSecure, publicCommit); err != nil {
		if err == ErrNotFound {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// MergePublicIntoSecure : voir Merger.
func (c *CLI) MergePublicIntoSecure(ctx context.Context, data []byte, secureTip, publicTip, message string, author Identity) (CommitInfo, error) {
	for _, h := range []string{secureTip, publicTip} {
		if err := checkHash(h); err != nil {
			return CommitInfo{}, err
		}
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
	if err := c.inHistory(ctx, BranchPublic, publicTip); err != nil {
		return CommitInfo{}, err
	}
	tip, err := c.tip(ctx, BranchSecure)
	if err != nil {
		return CommitInfo{}, err
	}
	if tip != secureTip {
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
	out, err := c.execEnv(ctx, []byte(message), env, "--git-dir="+c.cfg.RepoDir,
		"commit-tree", tree, "-p", secureTip, "-p", publicTip, "-F", "-")
	if err != nil {
		return CommitInfo{}, err
	}
	hash := strings.TrimSpace(string(out))
	// Seule la branche secure est mise à jour, avec compare-and-swap.
	if _, err := c.run(ctx, nil, "update-ref", "-m", "xmlvault: fusion public vers secure",
		"refs/heads/"+BranchSecure, hash, secureTip); err != nil {
		if now, terr := c.tip(ctx, BranchSecure); terr == nil && now != secureTip {
			return CommitInfo{}, ErrBaseMoved
		}
		return CommitInfo{}, err
	}
	return c.showCommit(ctx, hash)
}
