package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/xmlvault/xmlvault/internal/auth"
	"github.com/xmlvault/xmlvault/internal/rbac"
)

// Accounts est le auth.Store persistant (comptes et sessions).
type Accounts struct {
	d *DB
}

var _ auth.Store = (*Accounts)(nil)

// Accounts retourne le stockage des comptes et sessions.
func (d *DB) Accounts() *Accounts { return &Accounts{d: d} }

// ts : instant → entier (0 pour l'instant zéro) ; fromTS : l'inverse.
func ts(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UTC().UnixNano()
}

func fromTS(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

const selectUser = `SELECT id, username, display_name, email, role, password_hash, disabled, failed_logins, locked_until, token_version, created_at, updated_at FROM users`

type scanner interface{ Scan(...any) error }

func scanUser(r scanner) (auth.User, error) {
	var u auth.User
	var role string
	var locked, created, updated int64
	if err := r.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &role, &u.PasswordHash, &u.Disabled, &u.FailedLogins, &locked, &u.TokenVersion, &created, &updated); err != nil {
		return u, err
	}
	u.Role, u.LockedUntil, u.CreatedAt, u.UpdatedAt = rbac.Role(role), fromTS(locked), fromTS(created), fromTS(updated)
	return u, nil
}

func (a *Accounts) CreateUser(ctx context.Context, u auth.User) (auth.User, error) {
	res, err := a.d.db.ExecContext(ctx,
		`INSERT INTO users (username, display_name, email, role, password_hash, disabled, failed_logins, locked_until, token_version, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.Username, u.DisplayName, u.Email, string(u.Role), u.PasswordHash, u.Disabled, u.FailedLogins, ts(u.LockedUntil), u.TokenVersion, ts(u.CreatedAt), ts(u.UpdatedAt))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed: users.username") {
			return auth.User{}, auth.ErrUserExists
		}
		return auth.User{}, fmt.Errorf("store: création du compte: %w", err)
	}
	if u.ID, err = res.LastInsertId(); err != nil {
		return auth.User{}, err
	}
	return u, nil
}

func (a *Accounts) one(ctx context.Context, where string, arg any) (auth.User, error) {
	u, err := scanUser(a.d.db.QueryRowContext(ctx, selectUser+" WHERE "+where, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return auth.User{}, auth.ErrNoUser
	}
	if err != nil {
		return auth.User{}, fmt.Errorf("store: compte: %w", err)
	}
	return u, nil
}

func (a *Accounts) UserByID(ctx context.Context, id int64) (auth.User, error) {
	return a.one(ctx, "id = ?", id)
}

func (a *Accounts) UserByName(ctx context.Context, username string) (auth.User, error) {
	return a.one(ctx, "username = ?", username)
}

func (a *Accounts) ListUsers(ctx context.Context) ([]auth.User, error) {
	rows, err := a.d.db.QueryContext(ctx, selectUser+" ORDER BY username")
	if err != nil {
		return nil, fmt.Errorf("store: comptes: %w", err)
	}
	defer rows.Close()
	var out []auth.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("store: comptes: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (a *Accounts) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := a.d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (a *Accounts) RecordUnknownLogin(ctx context.Context) error {
	_, err := a.d.db.ExecContext(ctx, `UPDATE login_probes SET count = count + 1 WHERE id = 1`)
	return err
}

func (a *Accounts) UpdateUser(ctx context.Context, u auth.User) error {
	res, err := a.d.db.ExecContext(ctx,
		`UPDATE users SET display_name = ?, email = ?, role = ?, password_hash = ?, disabled = ?, failed_logins = ?, locked_until = ?, token_version = ?, updated_at = ? WHERE id = ?`,
		u.DisplayName, u.Email, string(u.Role), u.PasswordHash, u.Disabled, u.FailedLogins, ts(u.LockedUntil), u.TokenVersion, ts(u.UpdatedAt), u.ID)
	if err != nil {
		return fmt.Errorf("store: mise à jour du compte: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return auth.ErrNoUser
	}
	return nil
}

// --- Sessions ------------------------------------------------------------

const selectSession = `SELECT id, user_id, refresh_hash, created_at, idle_expires, expires, ip, revoked_at FROM sessions`

func scanSession(r scanner) (auth.Session, error) {
	var s auth.Session
	var created, idle, exp, revoked int64
	if err := r.Scan(&s.ID, &s.UserID, &s.RefreshHash, &created, &idle, &exp, &s.IP, &revoked); err != nil {
		return s, err
	}
	s.CreatedAt, s.IdleExpires, s.Expires, s.RevokedAt = fromTS(created), fromTS(idle), fromTS(exp), fromTS(revoked)
	return s, nil
}

func (a *Accounts) CreateSession(ctx context.Context, s auth.Session) error {
	_, err := a.d.db.ExecContext(ctx,
		`INSERT INTO sessions (id, user_id, refresh_hash, created_at, idle_expires, expires, ip, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		s.ID, s.UserID, s.RefreshHash, ts(s.CreatedAt), ts(s.IdleExpires), ts(s.Expires), s.IP, ts(s.RevokedAt))
	if err != nil {
		return fmt.Errorf("store: création de session: %w", err)
	}
	return nil
}

func (a *Accounts) SessionByID(ctx context.Context, id string) (auth.Session, error) {
	s, err := scanSession(a.d.db.QueryRowContext(ctx, selectSession+" WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return auth.Session{}, auth.ErrNoSession
	}
	if err != nil {
		return auth.Session{}, fmt.Errorf("store: session: %w", err)
	}
	return s, nil
}

func (a *Accounts) RotateRefresh(ctx context.Context, old, new []byte, now, idleExpires time.Time) (auth.Session, error) {
	var out auth.Session
	var reuse bool
	err := a.d.tx(ctx, func(tx *sql.Tx) error {
		s, err := scanSession(tx.QueryRowContext(ctx, selectSession+" WHERE refresh_hash = ?", old))
		if errors.Is(err, sql.ErrNoRows) {
			// déjà échangé ? → rejeu : la session entière est révoquée.
			var sid string
			err := tx.QueryRowContext(ctx, `SELECT session_id FROM refresh_used WHERE hash = ?`, old).Scan(&sid)
			if errors.Is(err, sql.ErrNoRows) {
				return auth.ErrNoSession
			}
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at = 0`, ts(now), sid); err != nil {
				return err
			}
			if out, err = scanSession(tx.QueryRowContext(ctx, selectSession+" WHERE id = ?", sid)); err != nil {
				return err
			}
			reuse = true
			return nil
		}
		if err != nil {
			return err
		}
		if !s.RevokedAt.IsZero() || !now.Before(s.IdleExpires) || !now.Before(s.Expires) {
			return auth.ErrNoSession
		}
		if idleExpires.After(s.Expires) {
			idleExpires = s.Expires
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO refresh_used (hash, session_id) VALUES (?, ?)`, old, s.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET refresh_hash = ?, idle_expires = ? WHERE id = ?`, new, ts(idleExpires), s.ID); err != nil {
			return err
		}
		s.RefreshHash, s.IdleExpires = new, fromTS(ts(idleExpires))
		out = s
		return nil
	})
	if err != nil {
		return auth.Session{}, err
	}
	if reuse {
		return out, auth.ErrRefreshReuse
	}
	return out, nil
}

func (a *Accounts) RevokeSession(ctx context.Context, id string, at time.Time) error {
	_, err := a.d.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at = 0`, ts(at), id)
	return err
}

func (a *Accounts) RevokeUserSessions(ctx context.Context, userID int64, at time.Time) error {
	_, err := a.d.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at = 0`, ts(at), userID)
	return err
}
