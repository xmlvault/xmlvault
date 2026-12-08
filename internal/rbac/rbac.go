// Package rbac définit les rôles, les permissions et l'identité d'une
// requête authentifiée. La politique est « refus par défaut » : un rôle
// inconnu, un Principal vide ou une permission absente de la table sont
// refusés.
package rbac

import (
	"errors"
	"regexp"
	"strings"

	"github.com/xmlvault/xmlvault/internal/gitbackend"
)

// ErrNotFound est l'unique erreur renvoyée pour une ressource hors du
// périmètre de l'appelant comme pour une ressource inexistante : la couche
// HTTP en fait un 404 identique dans les deux cas, pour ne rien laisser
// deviner de ce qui existe ailleurs.
var ErrNotFound = errors.New("introuvable")

// Role est le rôle d'un compte.
type Role string

const (
	RoleUser       Role = "user"        // dossier public
	RoleSecureUser Role = "secure_user" // dossier secure
	RoleAdmin      Role = "admin"       // tout, conflits, comptes, audit
)

// Valid indique un rôle connu.
func (r Role) Valid() bool { return r == RoleUser || r == RoleSecureUser || r == RoleAdmin }

// Permission est une capacité élémentaire.
type Permission string

const (
	PublicRead  Permission = "public.read"  // modifications en attente, historique, diff, versions de public
	PublicWrite Permission = "public.write" // commit, étiquette, restauration sur public
	SecureRead  Permission = "secure.read"  // idem pour secure
	SecureWrite Permission = "secure.write" // idem pour secure (nœuds secure seulement : règle du domaine)
	SyncRead    Permission = "sync.read"    // état de synchronisation vu de secure (sans détail de conflit)
	SyncAdmin   Permission = "sync.admin"   // état complet, file de conflits, arbitrage
	UsersManage Permission = "users.manage" // comptes et rôles
	AuditRead   Permission = "audit.read"   // journal d'audit
	SystemRead  Permission = "system.read"  // état du watcher et du serveur
	AccountSelf Permission = "account.self" // son propre mot de passe, ses sessions
)

var policy = map[Role]map[Permission]bool{
	RoleUser: {
		PublicRead: true, PublicWrite: true, AccountSelf: true,
	},
	RoleSecureUser: {
		SecureRead: true, SecureWrite: true, SyncRead: true, AccountSelf: true,
	},
	RoleAdmin: {
		PublicRead: true, PublicWrite: true, SecureRead: true, SecureWrite: true,
		SyncRead: true, SyncAdmin: true, UsersManage: true, AuditRead: true, SystemRead: true, AccountSelf: true,
	},
}

// Principal est l'identité d'une requête, établie par auth à partir de la
// session. Le rôle est celui de la base au moment de la requête.
type Principal struct {
	UserID      int64
	Username    string
	DisplayName string
	Email       string
	Role        Role
	SessionID   string
	IP          string // adresse cliente, pour l'audit (posée par la couche HTTP)
}

// Authenticated indique un Principal établi (pas la valeur zéro).
func (p Principal) Authenticated() bool {
	return p.UserID > 0 && p.Username != "" && p.SessionID != "" && p.Role.Valid()
}

// Allowed applique la politique, refus par défaut.
func Allowed(p Principal, perm Permission) bool {
	if !p.Authenticated() {
		return false
	}
	return policy[p.Role][perm]
}

// Require renvoie ErrNotFound si la permission manque.
func Require(p Principal, perm Permission) error {
	if !Allowed(p, perm) {
		return ErrNotFound
	}
	return nil
}

var emailRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,63}$`)

// Identity est l'identité git des commits faits au nom de la session : celle
// qui valide dans l'interface est l'auteur, jamais le dossier.
func (p Principal) Identity() gitbackend.Identity {
	name := strings.TrimSpace(p.DisplayName)
	if name == "" {
		name = p.Username
	}
	email := p.Email
	if !emailRe.MatchString(email) {
		email = p.Username + "@users.xmlvault.invalid"
	}
	return gitbackend.Identity{Name: name, Email: email}
}
