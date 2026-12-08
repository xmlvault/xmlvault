// Package store est la base SQLite du serveur : conflits, comptes, sessions
// et journal d'audit. Elle est séparée du dépôt XML et réservée à
// l'utilisateur OS du serveur (fichier 0600).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"

	_ "modernc.org/sqlite" // pilote « sqlite », pur Go
)

// DB est la base du serveur.
type DB struct {
	db *sql.DB
}

// migrations : la version de schéma est PRAGMA user_version (index + 1).
// Ne jamais modifier une migration publiée : en ajouter une.
var migrations = []string{
	`CREATE TABLE conflicts (
		seq               INTEGER PRIMARY KEY AUTOINCREMENT,
		secure_tip        TEXT    NOT NULL,
		public_tip        TEXT    NOT NULL,
		status            TEXT    NOT NULL CHECK (status IN ('open', 'resolved', 'superseded')),
		opened_at         INTEGER NOT NULL,
		closed_at         INTEGER,
		resolution        TEXT    NOT NULL DEFAULT '',
		resolved_by       TEXT    NOT NULL DEFAULT '',
		resolution_commit TEXT    NOT NULL DEFAULT ''
	);
	CREATE UNIQUE INDEX conflicts_one_open ON conflicts (status) WHERE status = 'open';
	CREATE TABLE conflict_items (
		conflict_seq INTEGER NOT NULL REFERENCES conflicts (seq),
		pos          INTEGER NOT NULL,
		kind         TEXT    NOT NULL,
		node_id      TEXT    NOT NULL,
		path         TEXT    NOT NULL,
		ancestor_id  TEXT    NOT NULL,
		detail       TEXT    NOT NULL,
		PRIMARY KEY (conflict_seq, pos)
	);
	-- historique des conflits : un conflit fermé est figé, rien n'est supprimé.
	CREATE TRIGGER conflicts_closed_frozen BEFORE UPDATE ON conflicts
		WHEN OLD.status <> 'open'
		BEGIN SELECT RAISE(ABORT, 'conflit fermé : non modifiable'); END;
	CREATE TRIGGER conflicts_no_delete BEFORE DELETE ON conflicts
		BEGIN SELECT RAISE(ABORT, 'historique des conflits : suppression interdite'); END;
	CREATE TRIGGER conflict_items_frozen BEFORE UPDATE ON conflict_items
		BEGIN SELECT RAISE(ABORT, 'points de conflit : non modifiables'); END;
	CREATE TRIGGER conflict_items_no_delete BEFORE DELETE ON conflict_items
		BEGIN SELECT RAISE(ABORT, 'points de conflit : suppression interdite'); END;`,

	`CREATE TABLE users (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		username      TEXT    NOT NULL UNIQUE,
		display_name  TEXT    NOT NULL,
		email         TEXT    NOT NULL DEFAULT '',
		role          TEXT    NOT NULL CHECK (role IN ('user', 'secure_user', 'admin')),
		password_hash TEXT    NOT NULL,
		disabled      INTEGER NOT NULL DEFAULT 0,
		failed_logins INTEGER NOT NULL DEFAULT 0,
		locked_until  INTEGER NOT NULL DEFAULT 0,
		token_version INTEGER NOT NULL DEFAULT 0,
		created_at    INTEGER NOT NULL,
		updated_at    INTEGER NOT NULL
	);
	CREATE TRIGGER users_no_delete BEFORE DELETE ON users
		BEGIN SELECT RAISE(ABORT, 'comptes : désactiver plutôt que supprimer'); END;
	CREATE TABLE sessions (
		id           TEXT    PRIMARY KEY,
		user_id      INTEGER NOT NULL REFERENCES users (id),
		refresh_hash BLOB    NOT NULL UNIQUE,
		created_at   INTEGER NOT NULL,
		idle_expires INTEGER NOT NULL,
		expires      INTEGER NOT NULL,
		ip           TEXT    NOT NULL DEFAULT '',
		revoked_at   INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX sessions_user ON sessions (user_id);
	-- refresh tokens déjà échangés : un rejeu révoque la session.
	CREATE TABLE refresh_used (
		hash       BLOB PRIMARY KEY,
		session_id TEXT NOT NULL REFERENCES sessions (id)
	);
	CREATE TABLE audit (
		seq    INTEGER PRIMARY KEY AUTOINCREMENT,
		at     INTEGER NOT NULL,
		actor  TEXT    NOT NULL,
		action TEXT    NOT NULL,
		level  TEXT    NOT NULL,
		detail TEXT    NOT NULL,
		ip     TEXT    NOT NULL
	);
	CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
		BEGIN SELECT RAISE(ABORT, 'audit : journal en ajout seul'); END;
	CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
		BEGIN SELECT RAISE(ABORT, 'audit : journal en ajout seul'); END;`,

	// échecs de connexion sur des comptes inconnus (compteur à une ligne :
	// l'écriture égalise la durée avec un échec sur un compte existant).
	`CREATE TABLE login_probes (
		id    INTEGER PRIMARY KEY CHECK (id = 1),
		count INTEGER NOT NULL
	);
	INSERT INTO login_probes (id, count) VALUES (1, 0);`,
}

// Open ouvre (ou crée) la base et applique les migrations. Le fichier est
// créé en 0600 ; un fichier existant accessible au groupe ou aux autres est
// ramené à 0600.
func Open(path string) (*DB, error) {
	if path == "" || strings.ContainsAny(path, "?#") {
		return nil, fmt.Errorf("store: chemin de base invalide %q", path)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	st, err := f.Stat()
	f.Close()
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("store: %s n'est pas un fichier ordinaire", path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
	}
	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	db.SetMaxOpenConns(1) // un seul écrivain : sérialise les transactions
	d := &DB{db: db}
	if err := d.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return d, nil
}

// Close ferme la base.
func (d *DB) Close() error { return d.db.Close() }

func (d *DB) migrate(ctx context.Context) error {
	var v int
	if err := d.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return fmt.Errorf("store: version de schéma: %w", err)
	}
	if v > len(migrations) {
		return fmt.Errorf("store: schéma v%d plus récent que ce serveur (v%d)", v, len(migrations))
	}
	for i := v; i < len(migrations); i++ {
		if err := d.tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", i+1))
			return err
		}); err != nil {
			return fmt.Errorf("store: migration %d: %w", i+1, err)
		}
	}
	return nil
}

func (d *DB) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}
