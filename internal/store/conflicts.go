package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/xmlvault/xmlvault/internal/orchestrator"
)

// Conflicts est le orchestrator.ConflictStore persistant.
type Conflicts struct {
	d *DB
}

var _ orchestrator.ConflictStore = (*Conflicts)(nil)

// Conflicts retourne le stockage des conflits.
func (d *DB) Conflicts() *Conflicts { return &Conflicts{d: d} }

// ErrConflictAlreadyOpen : Open alors qu'un conflit est déjà ouvert.
var ErrConflictAlreadyOpen = errors.New("store: un conflit est déjà ouvert")

const conflictPrefix = "conflict-"

func conflictID(seq int64) string { return fmt.Sprintf("%s%04d", conflictPrefix, seq) }

func parseConflictID(id string) (int64, bool) {
	s, ok := strings.CutPrefix(id, conflictPrefix)
	if !ok || len(s) < 4 || len(s) > 18 {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || conflictID(n) != id {
		return 0, false
	}
	return n, true
}

func unix(t time.Time) int64 { return t.UTC().UnixNano() }

// Open : voir orchestrator.ConflictStore.
func (s *Conflicts) Open(c orchestrator.Conflict) (orchestrator.Conflict, error) {
	ctx := context.Background()
	if c.OpenedAt.IsZero() {
		c.OpenedAt = time.Now()
	}
	err := s.d.tx(ctx, func(tx *sql.Tx) error {
		var open int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM conflicts WHERE status = 'open'`).Scan(&open); err != nil {
			return err
		}
		if open > 0 {
			return ErrConflictAlreadyOpen
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO conflicts (secure_tip, public_tip, status, opened_at) VALUES (?, ?, 'open', ?)`,
			c.SecureTip, c.PublicTip, unix(c.OpenedAt))
		if err != nil {
			return err
		}
		seq, err := res.LastInsertId()
		if err != nil {
			return err
		}
		for i, it := range c.Items {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO conflict_items (conflict_seq, pos, kind, node_id, path, ancestor_id, detail) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				seq, i, string(it.Kind), it.NodeID, it.Path, it.AncestorID, it.Detail); err != nil {
				return err
			}
		}
		c.ID = conflictID(seq)
		return nil
	})
	if err != nil {
		return orchestrator.Conflict{}, fmt.Errorf("store: ouverture du conflit: %w", err)
	}
	c.Status = orchestrator.ConflictOpen
	c.Items = append([]orchestrator.ConflictItem(nil), c.Items...)
	c.ClosedAt, c.Resolution, c.ResolvedBy, c.Commit = time.Time{}, "", "", ""
	return c, nil
}

// Close : voir orchestrator.ConflictStore.
func (s *Conflicts) Close(id string, cl orchestrator.Closure) error {
	if cl.Status != orchestrator.ConflictResolved && cl.Status != orchestrator.ConflictSuperseded {
		return fmt.Errorf("store: statut de fermeture invalide %q", cl.Status)
	}
	seq, ok := parseConflictID(id)
	if !ok {
		return orchestrator.ErrConflictNotFound
	}
	if cl.At.IsZero() {
		cl.At = time.Now()
	}
	ctx := context.Background()
	return s.d.tx(ctx, func(tx *sql.Tx) error {
		var status string
		err := tx.QueryRowContext(ctx, `SELECT status FROM conflicts WHERE seq = ?`, seq).Scan(&status)
		if errors.Is(err, sql.ErrNoRows) {
			return orchestrator.ErrConflictNotFound
		}
		if err != nil {
			return err
		}
		if status != string(orchestrator.ConflictOpen) {
			return orchestrator.ErrConflictClosed
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE conflicts SET status = ?, closed_at = ?, resolution = ?, resolved_by = ?, resolution_commit = ? WHERE seq = ? AND status = 'open'`,
			string(cl.Status), unix(cl.At), cl.Resolution, cl.By, cl.Commit, seq)
		return err
	})
}

const selectConflict = `SELECT seq, secure_tip, public_tip, status, opened_at, closed_at, resolution, resolved_by, resolution_commit FROM conflicts`

// Active : voir orchestrator.ConflictStore.
func (s *Conflicts) Active() (*orchestrator.Conflict, error) {
	cs, err := s.query(selectConflict + ` WHERE status = 'open'`)
	if err != nil || len(cs) == 0 {
		return nil, err
	}
	return &cs[0], nil
}

// Get : voir orchestrator.ConflictStore.
func (s *Conflicts) Get(id string) (*orchestrator.Conflict, error) {
	seq, ok := parseConflictID(id)
	if !ok {
		return nil, orchestrator.ErrConflictNotFound
	}
	cs, err := s.query(selectConflict+` WHERE seq = ?`, seq)
	if err != nil {
		return nil, err
	}
	if len(cs) == 0 {
		return nil, orchestrator.ErrConflictNotFound
	}
	return &cs[0], nil
}

// List : voir orchestrator.ConflictStore. limit <= 0 : 100.
func (s *Conflicts) List(offset, limit int) ([]orchestrator.Conflict, error) {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	return s.query(selectConflict+` ORDER BY seq DESC LIMIT ? OFFSET ?`, limit, offset)
}

func (s *Conflicts) query(q string, args ...any) ([]orchestrator.Conflict, error) {
	ctx := context.Background()
	rows, err := s.d.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: conflits: %w", err)
	}
	var out []orchestrator.Conflict
	var seqs []int64
	for rows.Next() {
		var (
			c        orchestrator.Conflict
			seq      int64
			status   string
			opened   int64
			closedAt sql.NullInt64
		)
		if err := rows.Scan(&seq, &c.SecureTip, &c.PublicTip, &status, &opened, &closedAt, &c.Resolution, &c.ResolvedBy, &c.Commit); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: conflits: %w", err)
		}
		c.ID, c.Status, c.OpenedAt = conflictID(seq), orchestrator.ConflictStatus(status), time.Unix(0, opened)
		if closedAt.Valid {
			c.ClosedAt = time.Unix(0, closedAt.Int64)
		}
		out = append(out, c)
		seqs = append(seqs, seq)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("store: conflits: %w", err)
	}
	for i, seq := range seqs {
		items, err := s.items(ctx, seq)
		if err != nil {
			return nil, err
		}
		out[i].Items = items
	}
	return out, nil
}

func (s *Conflicts) items(ctx context.Context, seq int64) ([]orchestrator.ConflictItem, error) {
	rows, err := s.d.db.QueryContext(ctx,
		`SELECT kind, node_id, path, ancestor_id, detail FROM conflict_items WHERE conflict_seq = ? ORDER BY pos`, seq)
	if err != nil {
		return nil, fmt.Errorf("store: points de conflit: %w", err)
	}
	defer rows.Close()
	var out []orchestrator.ConflictItem
	for rows.Next() {
		var it orchestrator.ConflictItem
		var kind string
		if err := rows.Scan(&kind, &it.NodeID, &it.Path, &it.AncestorID, &it.Detail); err != nil {
			return nil, fmt.Errorf("store: points de conflit: %w", err)
		}
		it.Kind = orchestrator.ConflictKind(kind)
		out = append(out, it)
	}
	return out, rows.Err()
}
