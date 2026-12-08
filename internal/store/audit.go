package store

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xmlvault/xmlvault/internal/audit"
)

// Audit est le journal d'audit persistant, en ajout seul (triggers).
type Audit struct {
	d *DB
}

var (
	_ audit.Logger = (*Audit)(nil)
	_ audit.Reader = (*Audit)(nil)
)

// Audit retourne le journal d'audit.
func (d *DB) Audit() *Audit { return &Audit{d: d} }

// clip borne un champ et retire les caractères de contrôle (pas d'injection
// dans les journaux).
func clip(s string, n int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > n {
		s = s[:n]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// Record : voir audit.Logger. Un échec d'écriture est signalé sur la sortie
// d'erreur (sans le détail), il ne bloque pas l'appelant.
func (a *Audit) Record(e audit.Event) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	_, err := a.d.db.Exec(`INSERT INTO audit (at, actor, action, level, detail, ip) VALUES (?, ?, ?, ?, ?, ?)`,
		ts(e.Time), clip(e.Actor, 100), clip(e.Action, 64), clip(e.Level, 16), clip(e.Detail, 1000), clip(e.IP, 64))
	if err != nil {
		log.Printf("store: audit non enregistré (%s): %v", clip(e.Action, 64), err)
	}
}

// List retourne les événements, du plus récent au plus ancien.
func (a *Audit) List(ctx context.Context, q audit.Query) ([]audit.Event, error) {
	where := []string{"1 = 1"}
	var args []any
	for _, f := range []struct{ col, v string }{{"actor", q.Actor}, {"action", q.Action}, {"level", q.Level}} {
		if f.v != "" {
			where = append(where, f.col+" = ?")
			args = append(args, f.v)
		}
	}
	if !q.Since.IsZero() {
		where = append(where, "at >= ?")
		args = append(args, ts(q.Since))
	}
	if !q.Until.IsZero() {
		where = append(where, "at < ?")
		args = append(args, ts(q.Until))
	}
	if q.Limit <= 0 || q.Limit > 1000 {
		q.Limit = 100
	}
	if q.Offset < 0 {
		q.Offset = 0
	}
	args = append(args, q.Limit, q.Offset)
	rows, err := a.d.db.QueryContext(ctx,
		`SELECT at, actor, action, level, detail, ip FROM audit WHERE `+strings.Join(where, " AND ")+` ORDER BY seq DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: audit: %w", err)
	}
	defer rows.Close()
	var out []audit.Event
	for rows.Next() {
		var e audit.Event
		var at int64
		if err := rows.Scan(&at, &e.Actor, &e.Action, &e.Level, &e.Detail, &e.IP); err != nil {
			return nil, fmt.Errorf("store: audit: %w", err)
		}
		e.Time = fromTS(at)
		out = append(out, e)
	}
	return out, rows.Err()
}
