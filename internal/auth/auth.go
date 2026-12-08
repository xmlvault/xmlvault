// Package auth gère les comptes locaux et les sessions web : mots de passe
// argon2id, jeton d'accès JWT court (15 min) et refresh token opaque à
// rotation (la réutilisation d'un jeton déjà échangé révoque la session),
// verrouillage progressif par compte, limitation par adresse IP, jeton CSRF
// lié à la session.
//
// Le rôle n'est jamais lu dans le jeton : chaque requête recharge le compte
// et la session, donc une désactivation, un changement de rôle ou de mot de
// passe prend effet immédiatement.
package auth

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/ratelimit"
	"github.com/xmlvault/xmlvault/internal/rbac"
)

// Erreurs publiques. Les échecs de connexion renvoient tous
// ErrInvalidCredentials (compte inconnu, désactivé, verrouillé ou mauvais mot
// de passe) : aucune énumération de comptes.
var (
	ErrInvalidCredentials  = errors.New("identifiant ou mot de passe incorrect")
	ErrRateLimited         = errors.New("trop de tentatives, réessayez plus tard")
	ErrInvalidSession      = errors.New("session invalide ou expirée")
	ErrInvalidInput        = errors.New("donnée de compte invalide")
	ErrUserExists          = errors.New("ce nom d'utilisateur existe déjà")
	ErrNoUser              = errors.New("compte inconnu")
	ErrLastAdmin           = errors.New("au moins un administrateur actif doit subsister")
	ErrAlreadyBootstrapped = errors.New("des comptes existent déjà")
)

// Erreurs des Store.
var (
	ErrNoSession    = errors.New("auth: session inconnue")
	ErrRefreshReuse = errors.New("auth: refresh token déjà utilisé")
)

// Actions auditées.
const (
	ActionLogin          = "login"
	ActionLoginFailed    = "login_failed"
	ActionAccountLocked  = "account_locked"
	ActionLogout         = "logout"
	ActionRefreshReuse   = "refresh_token_reuse" // vol de jeton probable : session révoquée
	ActionUserCreated    = "user_created"
	ActionUserUpdated    = "user_updated"
	ActionPasswordChange = "password_changed"
)

// User est un compte.
type User struct {
	ID           int64
	Username     string // minuscules, ^[a-z0-9][a-z0-9._-]{0,63}$
	DisplayName  string
	Email        string // facultatif
	Role         rbac.Role
	PasswordHash string
	Disabled     bool
	FailedLogins int
	LockedUntil  time.Time
	TokenVersion int64 // incrémenté à chaque changement de rôle, de mot de passe ou d'activation
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Session est une session web (une « famille » de refresh tokens).
type Session struct {
	ID          string
	UserID      int64
	RefreshHash []byte // empreinte du refresh token courant
	CreatedAt   time.Time
	IdleExpires time.Time // repoussée à chaque rotation, bornée par Expires
	Expires     time.Time // durée de vie absolue
	IP          string
	RevokedAt   time.Time
}

func (s Session) active(now time.Time) bool {
	return s.RevokedAt.IsZero() && now.Before(s.IdleExpires) && now.Before(s.Expires)
}

// Store persiste comptes et sessions (internal/store : SQLite).
type Store interface {
	CreateUser(ctx context.Context, u User) (User, error) // ErrUserExists
	UserByID(ctx context.Context, id int64) (User, error) // ErrNoUser
	UserByName(ctx context.Context, username string) (User, error)
	ListUsers(ctx context.Context) ([]User, error)
	// RecordUnknownLogin compte un échec sur un compte inconnu, désactivé ou
	// verrouillé : une écriture, comme l'échec sur un compte existant, pour
	// que la durée de réponse ne révèle pas l'existence du compte.
	RecordUnknownLogin(ctx context.Context) error
	CountUsers(ctx context.Context) (int, error)
	UpdateUser(ctx context.Context, u User) error

	CreateSession(ctx context.Context, s Session) error
	SessionByID(ctx context.Context, id string) (Session, error) // ErrNoSession
	// RotateRefresh remplace, atomiquement, le refresh token d'une session
	// active : old devient « utilisé », new devient courant. Si old a déjà
	// été utilisé, la session est révoquée et ErrRefreshReuse est renvoyée
	// avec la session. Inconnu : ErrNoSession.
	RotateRefresh(ctx context.Context, old, new []byte, now, idleExpires time.Time) (Session, error)
	RevokeSession(ctx context.Context, id string, at time.Time) error
	RevokeUserSessions(ctx context.Context, userID int64, at time.Time) error
}

// Config configure le service.
type Config struct {
	Store      Store
	SigningKey []byte // clé maîtresse, 32 octets au moins
	Audit      audit.Logger
	Clock      func() time.Time
	Argon2     Argon2Params // zéro : DefaultArgon2()

	AccessTTL     time.Duration // défaut 15 min
	RefreshIdle   time.Duration // défaut 12 h
	SessionMaxAge time.Duration // défaut 7 jours

	LockThreshold int           // échecs avant verrouillage ; défaut 5
	LockBase      time.Duration // premier verrouillage ; doublé à chaque échec suivant ; défaut 1 min
	LockMax       time.Duration // défaut 1 h

	IPBurst    int           // tentatives par IP avant limitation ; défaut 10
	IPInterval time.Duration // une tentative regagnée toutes les… ; défaut 6 s
	HashSlots  int           // calculs argon2 simultanés ; défaut 4
}

// Service est le service d'authentification.
type Service struct {
	cfg   Config
	keys  keys
	ip    *ratelimit.Limiter
	slots chan struct{}
	dummy string // empreinte factice : même coût pour un compte inconnu
}

// New valide la configuration.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil {
		return nil, errors.New("auth: Store obligatoire")
	}
	if len(cfg.SigningKey) < 32 {
		return nil, errors.New("auth: clé de signature de 32 octets minimum")
	}
	if cfg.Audit == nil {
		cfg.Audit = audit.Nop{}
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.Argon2 == (Argon2Params{}) {
		cfg.Argon2 = DefaultArgon2()
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&cfg.AccessTTL, 15*time.Minute)
	def(&cfg.RefreshIdle, 12*time.Hour)
	def(&cfg.SessionMaxAge, 7*24*time.Hour)
	def(&cfg.LockBase, time.Minute)
	def(&cfg.LockMax, time.Hour)
	def(&cfg.IPInterval, 6*time.Second)
	if cfg.LockThreshold <= 0 {
		cfg.LockThreshold = 5
	}
	if cfg.IPBurst <= 0 {
		cfg.IPBurst = 10
	}
	if cfg.HashSlots <= 0 {
		cfg.HashSlots = 4
	}
	s := &Service{cfg: cfg, keys: deriveKeys(cfg.SigningKey), ip: ratelimit.New(cfg.IPBurst, cfg.IPInterval), slots: make(chan struct{}, cfg.HashSlots)}
	pw, err := randomToken(24)
	if err != nil {
		return nil, err
	}
	if s.dummy, err = hashPassword(pw, cfg.Argon2); err != nil {
		return nil, err
	}
	return s, nil
}

// Tokens est le résultat d'une connexion ou d'un rafraîchissement. La couche
// HTTP les pose en cookies HttpOnly; Secure; SameSite=Strict (CSRF : en-tête).
type Tokens struct {
	Access         string
	AccessExpires  time.Time
	Refresh        string
	RefreshExpires time.Time
	CSRF           string
}

func (s *Service) record(actor, action, ip, detail string) {
	s.cfg.Audit.Record(audit.Event{Time: s.cfg.Clock(), Actor: actor, Action: action, Level: "auth", IP: ip, Detail: detail})
}

// hash et verify passent par un nombre limité d'emplacements : argon2 coûte
// 64 Mio par calcul.
func (s *Service) acquire(ctx context.Context) error {
	select {
	case s.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) release() { <-s.slots }

func (s *Service) hash(ctx context.Context, pw string) (string, error) {
	if err := s.acquire(ctx); err != nil {
		return "", err
	}
	defer s.release()
	return hashPassword(pw, s.cfg.Argon2)
}

func (s *Service) verify(ctx context.Context, pw, h string) (ok, rehash bool, err error) {
	if err := s.acquire(ctx); err != nil {
		return false, false, err
	}
	defer s.release()
	return verifyPassword(pw, h, s.cfg.Argon2)
}

var usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// NormalizeUsername met en minuscules et vérifie le format.
func NormalizeUsername(u string) (string, bool) {
	u = strings.ToLower(strings.TrimSpace(u))
	return u, usernameRe.MatchString(u)
}

// auditName : nom tenté, tel quel s'il est bien formé (jamais d'entrée brute dans l'audit).
func auditName(u string) string {
	if n, ok := NormalizeUsername(u); ok {
		return n
	}
	return "(nom invalide)"
}

// Login ouvre une session.
func (s *Service) Login(ctx context.Context, username, password, ip string) (Tokens, rbac.Principal, error) {
	now := s.cfg.Clock()
	if !s.ip.Allow(ip, now) {
		s.record(auditName(username), ActionLoginFailed, ip, "limitation par adresse")
		return Tokens{}, rbac.Principal{}, ErrRateLimited
	}
	name, valid := NormalizeUsername(username)
	var u User
	var err error
	if valid {
		u, err = s.cfg.Store.UserByName(ctx, name)
	}
	if !valid || err != nil || u.Disabled || now.Before(u.LockedUntil) || len(password) > MaxPasswordLen {
		if err != nil && !errors.Is(err, ErrNoUser) {
			return Tokens{}, rbac.Principal{}, err
		}
		s.verify(ctx, password, s.dummy) // même coût que la vraie vérification
		if err := s.cfg.Store.RecordUnknownLogin(ctx); err != nil {
			return Tokens{}, rbac.Principal{}, err
		}
		reason := "compte inconnu ou désactivé"
		if valid && err == nil && now.Before(u.LockedUntil) {
			reason = "compte verrouillé"
		}
		s.record(auditName(username), ActionLoginFailed, ip, reason)
		return Tokens{}, rbac.Principal{}, ErrInvalidCredentials
	}
	ok, rehash, err := s.verify(ctx, password, u.PasswordHash)
	if err != nil && !errors.Is(err, errBadHash) {
		return Tokens{}, rbac.Principal{}, err
	}
	if !ok {
		u.FailedLogins++
		// une seule écriture d'audit par échec, verrouillage ou non : le
		// verrouillage ne doit pas coûter plus cher (il trahirait le compte).
		action, detail := ActionLoginFailed, fmt.Sprintf("mot de passe incorrect (%d échec(s))", u.FailedLogins)
		if u.FailedLogins >= s.cfg.LockThreshold {
			d := s.cfg.LockBase << min(u.FailedLogins-s.cfg.LockThreshold, 30)
			if d <= 0 || d > s.cfg.LockMax {
				d = s.cfg.LockMax
			}
			u.LockedUntil = now.Add(d)
			action, detail = ActionAccountLocked, detail+", verrouillé pour "+d.String()
		}
		u.UpdatedAt = now
		if err := s.cfg.Store.UpdateUser(ctx, u); err != nil {
			return Tokens{}, rbac.Principal{}, err
		}
		s.record(u.Username, action, ip, detail)
		return Tokens{}, rbac.Principal{}, ErrInvalidCredentials
	}
	if u.FailedLogins != 0 || !u.LockedUntil.IsZero() || rehash {
		u.FailedLogins, u.LockedUntil, u.UpdatedAt = 0, time.Time{}, now
		if rehash {
			if h, err := s.hash(ctx, password); err == nil {
				u.PasswordHash = h
			}
		}
		if err := s.cfg.Store.UpdateUser(ctx, u); err != nil {
			return Tokens{}, rbac.Principal{}, err
		}
	}
	sid, err := randomToken(18)
	if err != nil {
		return Tokens{}, rbac.Principal{}, err
	}
	refresh, err := randomToken(32)
	if err != nil {
		return Tokens{}, rbac.Principal{}, err
	}
	sess := Session{ID: sid, UserID: u.ID, RefreshHash: hashRefresh(refresh), CreatedAt: now,
		Expires: now.Add(s.cfg.SessionMaxAge), IP: ip}
	sess.IdleExpires = minTime(now.Add(s.cfg.RefreshIdle), sess.Expires)
	if err := s.cfg.Store.CreateSession(ctx, sess); err != nil {
		return Tokens{}, rbac.Principal{}, err
	}
	toks, err := s.tokens(u, sess, refresh, now)
	if err != nil {
		return Tokens{}, rbac.Principal{}, err
	}
	s.record(u.Username, ActionLogin, ip, "session ouverte")
	return toks, principal(u, sid), nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func principal(u User, sid string) rbac.Principal {
	return rbac.Principal{UserID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Email: u.Email, Role: u.Role, SessionID: sid}
}

func (s *Service) tokens(u User, sess Session, refresh string, now time.Time) (Tokens, error) {
	exp := now.Add(s.cfg.AccessTTL)
	access, err := s.keys.issue(claims{Iss: tokenIssuer, Aud: tokenAudience, Sub: strconv.FormatInt(u.ID, 10), Sid: sess.ID,
		Ver: u.TokenVersion, Iat: now.Unix(), Exp: exp.Unix()})
	if err != nil {
		return Tokens{}, err
	}
	return Tokens{Access: access, AccessExpires: exp, Refresh: refresh, RefreshExpires: sess.IdleExpires, CSRF: s.keys.csrfToken(sess.ID)}, nil
}

// Authenticate établit le Principal d'une requête à partir du jeton d'accès.
// Toute anomalie donne ErrInvalidSession.
func (s *Service) Authenticate(ctx context.Context, access string) (rbac.Principal, error) {
	now := s.cfg.Clock()
	c, err := s.keys.parse(access, now)
	if err != nil {
		return rbac.Principal{}, ErrInvalidSession
	}
	uid, _ := strconv.ParseInt(c.Sub, 10, 64)
	u, err := s.cfg.Store.UserByID(ctx, uid)
	if err != nil {
		return rbac.Principal{}, ErrInvalidSession
	}
	if u.Disabled || u.TokenVersion != c.Ver || !u.Role.Valid() {
		return rbac.Principal{}, ErrInvalidSession
	}
	sess, err := s.cfg.Store.SessionByID(ctx, c.Sid)
	if err != nil || sess.UserID != u.ID || !sess.active(now) {
		return rbac.Principal{}, ErrInvalidSession
	}
	return principal(u, sess.ID), nil
}

// CSRFToken retourne le jeton CSRF de la session du Principal (après un
// rechargement de page, l'interface le redemande).
func (s *Service) CSRFToken(p rbac.Principal) string {
	if !p.Authenticated() {
		return ""
	}
	return s.keys.csrfToken(p.SessionID)
}

// CheckCSRF vérifie le jeton CSRF d'une requête modifiante.
func (s *Service) CheckCSRF(p rbac.Principal, token string) bool {
	if !p.Authenticated() || token == "" {
		return false
	}
	return hmac.Equal([]byte(s.keys.csrfToken(p.SessionID)), []byte(token))
}

// Refresh échange un refresh token contre un nouveau couple de jetons.
func (s *Service) Refresh(ctx context.Context, refresh, ip string) (Tokens, rbac.Principal, error) {
	now := s.cfg.Clock()
	if !s.ip.Allow(ip, now) {
		return Tokens{}, rbac.Principal{}, ErrRateLimited
	}
	if refresh == "" || len(refresh) > 128 {
		return Tokens{}, rbac.Principal{}, ErrInvalidSession
	}
	next, err := randomToken(32)
	if err != nil {
		return Tokens{}, rbac.Principal{}, err
	}
	sess, err := s.cfg.Store.RotateRefresh(ctx, hashRefresh(refresh), hashRefresh(next), now, now.Add(s.cfg.RefreshIdle))
	if errors.Is(err, ErrRefreshReuse) {
		actor := "(inconnu)"
		if u, err := s.cfg.Store.UserByID(ctx, sess.UserID); err == nil {
			actor = u.Username
		}
		s.record(actor, ActionRefreshReuse, ip, "refresh token rejoué : session révoquée")
		return Tokens{}, rbac.Principal{}, ErrInvalidSession
	}
	if err != nil {
		if errors.Is(err, ErrNoSession) {
			return Tokens{}, rbac.Principal{}, ErrInvalidSession
		}
		return Tokens{}, rbac.Principal{}, err
	}
	u, err := s.cfg.Store.UserByID(ctx, sess.UserID)
	if err != nil || u.Disabled || !u.Role.Valid() {
		s.cfg.Store.RevokeSession(ctx, sess.ID, now)
		return Tokens{}, rbac.Principal{}, ErrInvalidSession
	}
	toks, err := s.tokens(u, sess, next, now)
	if err != nil {
		return Tokens{}, rbac.Principal{}, err
	}
	return toks, principal(u, sess.ID), nil
}

// Logout révoque la session du Principal.
func (s *Service) Logout(ctx context.Context, p rbac.Principal, ip string) error {
	if !p.Authenticated() {
		return ErrInvalidSession
	}
	if err := s.cfg.Store.RevokeSession(ctx, p.SessionID, s.cfg.Clock()); err != nil {
		return err
	}
	s.record(p.Username, ActionLogout, ip, "session fermée")
	return nil
}

// --- Gestion des comptes -------------------------------------------------
// Ces opérations ne contrôlent pas le rôle de l'appelant : c'est le rôle de
// serviceadmin (gestion des comptes) et de la couche API (compte personnel).

// NewUser décrit un compte à créer.
type NewUser struct {
	Username    string
	DisplayName string
	Email       string
	Role        rbac.Role
	Password    string
}

var emailRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,63}$`)

func checkDisplayName(n string) error {
	n = strings.TrimSpace(n)
	if n == "" || len(n) > 100 || !utf8.ValidString(n) {
		return fmt.Errorf("%w : nom affiché", ErrInvalidInput)
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' {
			return fmt.Errorf("%w : nom affiché", ErrInvalidInput)
		}
	}
	return nil
}

func (n *NewUser) check() error {
	name, ok := NormalizeUsername(n.Username)
	if !ok {
		return fmt.Errorf("%w : nom d'utilisateur (a-z, 0-9, . _ -, 64 max)", ErrInvalidInput)
	}
	n.Username = name
	if n.DisplayName == "" {
		n.DisplayName = name
	}
	n.DisplayName = strings.TrimSpace(n.DisplayName)
	if err := checkDisplayName(n.DisplayName); err != nil {
		return err
	}
	if n.Email != "" && !emailRe.MatchString(n.Email) {
		return fmt.Errorf("%w : email", ErrInvalidInput)
	}
	if !n.Role.Valid() {
		return fmt.Errorf("%w : rôle", ErrInvalidInput)
	}
	return CheckPassword(n.Password)
}

// CreateUser crée un compte.
func (s *Service) CreateUser(ctx context.Context, n NewUser, actor, ip string) (User, error) {
	if err := n.check(); err != nil {
		return User{}, err
	}
	h, err := s.hash(ctx, n.Password)
	if err != nil {
		return User{}, err
	}
	now := s.cfg.Clock()
	u, err := s.cfg.Store.CreateUser(ctx, User{Username: n.Username, DisplayName: n.DisplayName, Email: n.Email, Role: n.Role,
		PasswordHash: h, CreatedAt: now, UpdatedAt: now})
	if err != nil {
		return User{}, err
	}
	s.record(actor, ActionUserCreated, ip, fmt.Sprintf("compte %s (%s)", u.Username, u.Role))
	return u, nil
}

// Bootstrap crée le premier administrateur, seulement si aucun compte n'existe.
func (s *Service) Bootstrap(ctx context.Context, username, password string) (User, error) {
	n, err := s.cfg.Store.CountUsers(ctx)
	if err != nil {
		return User{}, err
	}
	if n > 0 {
		return User{}, ErrAlreadyBootstrapped
	}
	return s.CreateUser(ctx, NewUser{Username: username, Role: rbac.RoleAdmin, Password: password}, "system", "")
}

// Users liste les comptes (empreintes de mot de passe effacées).
func (s *Service) Users(ctx context.Context) ([]User, error) {
	us, err := s.cfg.Store.ListUsers(ctx)
	for i := range us {
		us[i].PasswordHash = ""
	}
	return us, err
}

// UserUpdate modifie un compte ; les champs nil sont inchangés.
type UserUpdate struct {
	DisplayName *string
	Email       *string
	Role        *rbac.Role
	Disabled    *bool
	Password    *string // réinitialisation par l'admin
	Unlock      bool    // remet à zéro le verrouillage
}

// UpdateUser applique une modification. Rôle, mot de passe et désactivation
// invalident immédiatement les jetons et sessions du compte. Retirer le
// dernier administrateur actif est refusé.
func (s *Service) UpdateUser(ctx context.Context, id int64, up UserUpdate, actor, ip string) (User, error) {
	u, err := s.cfg.Store.UserByID(ctx, id)
	if err != nil {
		return User{}, err
	}
	var changes []string
	revoke := false
	if up.DisplayName != nil {
		if err := checkDisplayName(*up.DisplayName); err != nil {
			return User{}, err
		}
		u.DisplayName = strings.TrimSpace(*up.DisplayName)
		changes = append(changes, "nom affiché")
	}
	if up.Email != nil {
		if *up.Email != "" && !emailRe.MatchString(*up.Email) {
			return User{}, fmt.Errorf("%w : email", ErrInvalidInput)
		}
		u.Email = *up.Email
		changes = append(changes, "email")
	}
	if up.Role != nil && *up.Role != u.Role {
		if !up.Role.Valid() {
			return User{}, fmt.Errorf("%w : rôle", ErrInvalidInput)
		}
		changes = append(changes, fmt.Sprintf("rôle %s → %s", u.Role, *up.Role))
		u.Role, revoke = *up.Role, true
	}
	if up.Disabled != nil && *up.Disabled != u.Disabled {
		u.Disabled, revoke = *up.Disabled, true
		changes = append(changes, map[bool]string{true: "désactivé", false: "réactivé"}[u.Disabled])
	}
	if up.Password != nil {
		if err := CheckPassword(*up.Password); err != nil {
			return User{}, err
		}
		if u.PasswordHash, err = s.hash(ctx, *up.Password); err != nil {
			return User{}, err
		}
		revoke = true
		changes = append(changes, "mot de passe réinitialisé")
	}
	if up.Unlock {
		u.FailedLogins, u.LockedUntil = 0, time.Time{}
		changes = append(changes, "déverrouillé")
	}
	if len(changes) == 0 {
		return u, nil
	}
	if err := s.keepAnAdmin(ctx, u); err != nil {
		return User{}, err
	}
	now := s.cfg.Clock()
	if revoke {
		u.TokenVersion++
	}
	u.UpdatedAt = now
	if err := s.cfg.Store.UpdateUser(ctx, u); err != nil {
		return User{}, err
	}
	if revoke {
		if err := s.cfg.Store.RevokeUserSessions(ctx, u.ID, now); err != nil {
			log.Printf("auth: révocation des sessions de %s: %v", u.Username, err)
		}
	}
	s.record(actor, ActionUserUpdated, ip, "compte "+u.Username+" : "+strings.Join(changes, ", "))
	u.PasswordHash = ""
	return u, nil
}

// keepAnAdmin refuse un état sans administrateur actif.
func (s *Service) keepAnAdmin(ctx context.Context, changed User) error {
	if changed.Role == rbac.RoleAdmin && !changed.Disabled {
		return nil
	}
	us, err := s.cfg.Store.ListUsers(ctx)
	if err != nil {
		return err
	}
	for _, u := range us {
		if u.ID != changed.ID && u.Role == rbac.RoleAdmin && !u.Disabled {
			return nil
		}
	}
	return ErrLastAdmin
}

// ChangePassword change le mot de passe du compte connecté : l'ancien est
// exigé, et toutes les sessions du compte sont fermées.
func (s *Service) ChangePassword(ctx context.Context, p rbac.Principal, old, new, ip string) error {
	if err := rbac.Require(p, rbac.AccountSelf); err != nil {
		return err
	}
	if !s.ip.Allow(ip, s.cfg.Clock()) {
		return ErrRateLimited
	}
	u, err := s.cfg.Store.UserByID(ctx, p.UserID)
	if err != nil {
		return ErrInvalidSession
	}
	ok, _, err := s.verify(ctx, old, u.PasswordHash)
	if err != nil && !errors.Is(err, errBadHash) {
		return err
	}
	if !ok {
		s.record(u.Username, ActionPasswordChange, ip, "refusé : ancien mot de passe incorrect")
		return ErrInvalidCredentials
	}
	if err := CheckPassword(new); err != nil {
		return err
	}
	if u.PasswordHash, err = s.hash(ctx, new); err != nil {
		return err
	}
	now := s.cfg.Clock()
	u.TokenVersion++
	u.UpdatedAt = now
	if err := s.cfg.Store.UpdateUser(ctx, u); err != nil {
		return err
	}
	if err := s.cfg.Store.RevokeUserSessions(ctx, u.ID, now); err != nil {
		return err
	}
	s.record(u.Username, ActionPasswordChange, ip, "mot de passe changé, sessions fermées")
	return nil
}
