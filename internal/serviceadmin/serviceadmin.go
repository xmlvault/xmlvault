// Package serviceadmin regroupe les opérations réservées à l'admin : état
// complet de la synchronisation, file de conflits et arbitrage, comptes et
// rôles, journal d'audit.
//
// Les opérations sur les dossiers et l'historique des deux branches passent
// par servicepublic et servicesecure, dont la politique accorde ces
// permissions à l'admin : rien n'est dupliqué ici.
package serviceadmin

import (
	"context"
	"errors"
	"time"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/auth"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/orchestrator"
	"github.com/xmlvault/xmlvault/internal/rbac"
)

// Orchestrator : la partie de orchestrator.Orchestrator utilisée ici.
type Orchestrator interface {
	Status() orchestrator.Status
	Trigger()
	Preview(ctx context.Context, req orchestrator.ResolveRequest) (orchestrator.Preview, error)
	Resolve(ctx context.Context, req orchestrator.ResolveRequest) (orchestrator.Result, error)
}

// WatcherState est l'état d'un watcher de dossier.
type WatcherState struct {
	Level     string // "public" ou "secure"
	Running   bool
	Runs      int64     // ingestions effectuées
	LastRun   time.Time // dernière ingestion
	LastError string    // dernière erreur, sans contenu de fichier
	ErrorAt   time.Time
}

// System fournit l'état des composants du serveur.
type System interface {
	Watchers() []WatcherState
}

// Config regroupe les dépendances. System est facultatif.
type Config struct {
	Orchestrator Orchestrator
	Conflicts    orchestrator.ConflictStore
	Auth         *auth.Service
	Audit        audit.Reader
	System       System
	// Render traduit un document interne (aperçu d'arbitrage) vers le format
	// des dossiers, pour l'afficher dans l'éditeur ; facultatif.
	Render func(internal []byte) ([]byte, error)
}

// Service est le service admin.
type Service struct {
	cfg Config
}

// New valide la configuration.
func New(cfg Config) (*Service, error) {
	if cfg.Orchestrator == nil || cfg.Conflicts == nil || cfg.Auth == nil || cfg.Audit == nil {
		return nil, errors.New("serviceadmin: configuration incomplète")
	}
	return &Service{cfg: cfg}, nil
}

// --- Synchronisation et conflits -----------------------------------------

// SyncStatus retourne l'état complet (dernière fusion, conflit détaillé, erreur).
func (s *Service) SyncStatus(p rbac.Principal) (orchestrator.Status, error) {
	if err := rbac.Require(p, rbac.SyncAdmin); err != nil {
		return orchestrator.Status{}, err
	}
	return s.cfg.Orchestrator.Status(), nil
}

// TriggerSync demande une synchronisation immédiate.
func (s *Service) TriggerSync(p rbac.Principal) error {
	if err := rbac.Require(p, rbac.SyncAdmin); err != nil {
		return err
	}
	s.cfg.Orchestrator.Trigger()
	return nil
}

// Conflicts retourne la file des conflits, du plus récent au plus ancien.
func (s *Service) Conflicts(p rbac.Principal, offset, limit int) ([]orchestrator.Conflict, error) {
	if err := rbac.Require(p, rbac.SyncAdmin); err != nil {
		return nil, err
	}
	return s.cfg.Conflicts.List(offset, limit)
}

// Conflict retourne un conflit.
func (s *Service) Conflict(p rbac.Principal, id string) (*orchestrator.Conflict, error) {
	if err := rbac.Require(p, rbac.SyncAdmin); err != nil {
		return nil, err
	}
	c, err := s.cfg.Conflicts.Get(id)
	if errors.Is(err, orchestrator.ErrConflictNotFound) {
		return nil, rbac.ErrNotFound
	}
	return c, err
}

// Arbitration est la décision d'un admin : Decisions (par nœud) ou Manual
// (document secure complet), exclusifs.
type Arbitration struct {
	ConflictID string
	Decisions  []domain.Decision
	Manual     []byte
	Message    string
}

func (a Arbitration) request(p rbac.Principal, ip string) orchestrator.ResolveRequest {
	return orchestrator.ResolveRequest{ConflictID: a.ConflictID, Decisions: a.Decisions, Manual: a.Manual, Message: a.Message, Admin: p.Identity(), IP: ip}
}

// Preview calcule la comparaison avant/après d'un arbitrage, sans écrire.
func (s *Service) Preview(ctx context.Context, p rbac.Principal, a Arbitration) (orchestrator.Preview, error) {
	if err := rbac.Require(p, rbac.SyncAdmin); err != nil {
		return orchestrator.Preview{}, err
	}
	return s.cfg.Orchestrator.Preview(ctx, a.request(p, ""))
}

// PreviewFile est Preview, avec le résultat traduit au format des dossiers
// (nil si Render n'est pas configuré).
func (s *Service) PreviewFile(ctx context.Context, p rbac.Principal, a Arbitration) (orchestrator.Preview, []byte, error) {
	pv, err := s.Preview(ctx, p, a)
	if err != nil || s.cfg.Render == nil {
		return pv, nil, err
	}
	f, err := s.cfg.Render(pv.After)
	return pv, f, err
}

// Resolve tranche le conflit : un commit signé par l'admin connecté.
func (s *Service) Resolve(ctx context.Context, p rbac.Principal, a Arbitration, ip string) (orchestrator.Result, error) {
	if err := rbac.Require(p, rbac.SyncAdmin); err != nil {
		return orchestrator.Result{}, err
	}
	return s.cfg.Orchestrator.Resolve(ctx, a.request(p, ip))
}

// --- Comptes -------------------------------------------------------------

func hideUser(err error) error {
	if errors.Is(err, auth.ErrNoUser) {
		return rbac.ErrNotFound
	}
	return err
}

// Users liste les comptes (sans empreinte de mot de passe).
func (s *Service) Users(ctx context.Context, p rbac.Principal) ([]auth.User, error) {
	if err := rbac.Require(p, rbac.UsersManage); err != nil {
		return nil, err
	}
	return s.cfg.Auth.Users(ctx)
}

// CreateUser crée un compte.
func (s *Service) CreateUser(ctx context.Context, p rbac.Principal, n auth.NewUser, ip string) (auth.User, error) {
	if err := rbac.Require(p, rbac.UsersManage); err != nil {
		return auth.User{}, err
	}
	u, err := s.cfg.Auth.CreateUser(ctx, n, p.Username, ip)
	u.PasswordHash = ""
	return u, err
}

// UpdateUser modifie un compte (rôle, activation, réinitialisation…).
func (s *Service) UpdateUser(ctx context.Context, p rbac.Principal, id int64, up auth.UserUpdate, ip string) (auth.User, error) {
	if err := rbac.Require(p, rbac.UsersManage); err != nil {
		return auth.User{}, err
	}
	u, err := s.cfg.Auth.UpdateUser(ctx, id, up, p.Username, ip)
	return u, hideUser(err)
}

// --- Système ------------------------------------------------------------

// Watchers retourne l'état des watchers.
func (s *Service) Watchers(p rbac.Principal) ([]WatcherState, error) {
	if err := rbac.Require(p, rbac.SystemRead); err != nil {
		return nil, err
	}
	if s.cfg.System == nil {
		return []WatcherState{}, nil
	}
	return s.cfg.System.Watchers(), nil
}

// --- Audit ---------------------------------------------------------------

// Audit consulte le journal d'audit.
func (s *Service) Audit(ctx context.Context, p rbac.Principal, q audit.Query) ([]audit.Event, error) {
	if err := rbac.Require(p, rbac.AuditRead); err != nil {
		return nil, err
	}
	return s.cfg.Audit.List(ctx, q)
}
