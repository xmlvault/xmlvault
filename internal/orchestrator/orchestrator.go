// Package orchestrator est le seul composant autorisé à fusionner : il intègre
// les commits de la branche public dans secure, jamais l'inverse. Les
// fusions sont sérialisées ; en cas de conflit, secure reste strictement
// intact et un conflit est ouvert pour l'admin.
package orchestrator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/domain/xsd"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
)

// Ingester met à jour le dossier secure après une fusion (ingest.Service).
type Ingester interface {
	Ingest(ctx context.Context, final bool) (retry bool, err error)
}

// Config configure l'orchestrateur.
type Config struct {
	Git       gitbackend.Merger
	Validator xsd.Validator
	Secure    Ingester
	Conflicts ConflictStore // défaut : en mémoire
	Audit     audit.Logger  // défaut : audit.Nop
	Author    gitbackend.Identity
	Clock     func() time.Time
	Limits    domain.Limits
	Interval  time.Duration // synchronisation périodique ; défaut 30 s
	MaxTries  int           // tentatives si secure avance pendant la fusion ; défaut 3
	OnError   func(error)
}

// Outcome est le résultat d'une synchronisation.
type Outcome string

const (
	OutcomeUpToDate Outcome = "up_to_date"
	OutcomeMerged   Outcome = "merged"
	OutcomeConflict Outcome = "conflict"
)

// Result décrit une synchronisation.
type Result struct {
	Outcome      Outcome
	PublicCommit string
	MergeCommit  string    // si Merged
	Conflict     *Conflict // si Conflict
}

// MergeInfo décrit la dernière fusion réussie.
type MergeInfo struct {
	Commit       string
	PublicCommit string
	At           time.Time
}

// Status est l'état brut de la synchronisation. Il contient des éléments
// secure (conflit) : le filtrage par rôle est fait par la couche API, un
// utilisateur public n'en voit rien.
type Status struct {
	State     string // "idle", "conflict" ou "error"
	LastCheck time.Time
	LastMerge *MergeInfo
	Conflict  *Conflict
	LastError string
}

// Orchestrator synchronise public vers secure.
type Orchestrator struct {
	cfg     Config
	mu      sync.Mutex // sérialise les fusions
	trigger chan struct{}

	smu    sync.Mutex
	status Status
}

// New valide la configuration.
func New(cfg Config) (*Orchestrator, error) {
	if cfg.Git == nil || cfg.Validator == nil || cfg.Secure == nil {
		return nil, errors.New("orchestrator: Git, Validator et Secure sont obligatoires")
	}
	if cfg.Conflicts == nil {
		cfg.Conflicts = NewMemoryConflicts()
	}
	if cfg.Audit == nil {
		cfg.Audit = audit.Nop{}
	}
	if cfg.Author == (gitbackend.Identity{}) {
		cfg.Author = gitbackend.Identity{Name: "xmlvault-sync", Email: "sync@xmlvault.invalid"}
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.Limits == (domain.Limits{}) {
		cfg.Limits = domain.DefaultLimits()
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 30 * time.Second
	}
	if cfg.MaxTries <= 0 {
		cfg.MaxTries = 3
	}
	if cfg.OnError == nil {
		cfg.OnError = func(err error) { log.Printf("orchestrator: %v", err) }
	}
	return &Orchestrator{cfg: cfg, trigger: make(chan struct{}, 1), status: Status{State: "idle"}}, nil
}

// Trigger demande une synchronisation ; non bloquant, les demandes sont coalescées.
func (o *Orchestrator) Trigger() {
	select {
	case o.trigger <- struct{}{}:
	default:
	}
}

// Status retourne l'état courant (copie).
func (o *Orchestrator) Status() Status {
	o.smu.Lock()
	defer o.smu.Unlock()
	s := o.status
	if s.LastMerge != nil {
		m := *s.LastMerge
		s.LastMerge = &m
	}
	if s.Conflict != nil {
		c := *s.Conflict
		c.Items = append([]ConflictItem(nil), c.Items...)
		s.Conflict = &c
	}
	return s
}

// Run synchronise au démarrage, sur Trigger et périodiquement, jusqu'à
// l'annulation de ctx.
func (o *Orchestrator) Run(ctx context.Context) error {
	tick := time.NewTicker(o.cfg.Interval)
	defer tick.Stop()
	o.runOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-o.trigger:
		case <-tick.C:
		}
		o.runOnce(ctx)
	}
}

func (o *Orchestrator) runOnce(ctx context.Context) {
	if _, err := o.SyncOnce(ctx); err != nil && ctx.Err() == nil {
		o.cfg.OnError(err)
	}
}

// SyncOnce intègre le sommet de public dans secure s'il ne l'est pas déjà.
func (o *Orchestrator) SyncOnce(ctx context.Context) (Result, error) {
	o.mu.Lock()
	defer o.mu.Unlock()

	var res Result
	var err error
	for try := 0; try < o.cfg.MaxTries; try++ {
		res, err = o.attempt(ctx)
		if !errors.Is(err, gitbackend.ErrBaseMoved) {
			break
		}
	}
	o.smu.Lock()
	o.status.LastCheck = o.cfg.Clock()
	if err != nil {
		o.status.State, o.status.LastError = "error", err.Error()
	} else {
		o.status.LastError = ""
		if res.Outcome == OutcomeConflict {
			o.status.State = "conflict"
		} else {
			o.status.State = "idle"
		}
		if res.Outcome != OutcomeConflict {
			o.status.Conflict = nil
		}
	}
	o.smu.Unlock()
	if err != nil && !errors.Is(err, context.Canceled) {
		o.record(audit.ActionSyncError, err.Error())
	}
	return res, err
}

func (o *Orchestrator) record(action, detail string) {
	o.cfg.Audit.Record(audit.Event{Time: o.cfg.Clock(), Actor: "system", Action: action, Level: "secure", Detail: detail})
}

// state est l'état des deux branches pour une fusion.
type state struct {
	pubTip, secTip     string
	base, ours, theirs *domain.Document
}

func (o *Orchestrator) parse(what string, b []byte) (*domain.Document, error) {
	d, err := domain.Parse(bytes.NewReader(b), o.cfg.Limits)
	if err != nil {
		return nil, fmt.Errorf("orchestrator: %s illisible: %w", what, err)
	}
	return d, nil
}

// tips lit les sommets des deux branches.
func (o *Orchestrator) tips(ctx context.Context) (pubData []byte, pubTip string, secData []byte, secTip string, err error) {
	if pubData, pubTip, err = o.cfg.Git.ReadFile(ctx, gitbackend.BranchPublic); err != nil {
		return
	}
	secData, secTip, err = o.cfg.Git.ReadFile(ctx, gitbackend.BranchSecure)
	return
}

// load lit et analyse la base de fusion et les deux versions.
func (o *Orchestrator) load(ctx context.Context, pubData []byte, pubTip string, secData []byte, secTip string) (*state, error) {
	baseHash, err := o.cfg.Git.MergeBase(ctx)
	if err != nil {
		return nil, err
	}
	baseData, err := o.cfg.Git.ReadFileAt(ctx, gitbackend.BranchPublic, baseHash)
	if err != nil {
		return nil, err
	}
	st := &state{pubTip: pubTip, secTip: secTip}
	if st.base, err = o.parse("base de fusion", baseData); err != nil {
		return nil, err
	}
	if st.ours, err = o.parse("version secure", secData); err != nil {
		return nil, err
	}
	if st.theirs, err = o.parse("version publique", pubData); err != nil {
		return nil, err
	}
	return st, nil
}

func (o *Orchestrator) attempt(ctx context.Context) (Result, error) {
	pubData, pubTip, secData, secTip, err := o.tips(ctx)
	if err != nil {
		return Result{}, err
	}
	merged, err := o.cfg.Git.IsMerged(ctx, pubTip)
	if err != nil {
		return Result{}, err
	}
	if merged {
		o.closeActive("public déjà intégré dans secure")
		return Result{Outcome: OutcomeUpToDate, PublicCommit: pubTip}, nil
	}

	// Un conflit déjà ouvert sur exactement le même état n'est pas rouvert.
	if active, err := o.cfg.Conflicts.Active(); err != nil {
		return Result{}, err
	} else if active != nil && active.SecureTip == secTip && active.PublicTip == pubTip {
		o.setConflict(active)
		return Result{Outcome: OutcomeConflict, PublicCommit: pubTip, Conflict: active}, nil
	}

	st, err := o.load(ctx, pubData, pubTip, secData, secTip)
	if err != nil {
		return Result{}, err
	}
	base, ours, theirs := st.base, st.ours, st.theirs

	mergedDoc, orphans, err := domain.MergePublic(base, ours, theirs)
	if err != nil {
		return Result{}, fmt.Errorf("orchestrator: fusion impossible (intégrité) : %w", err)
	}
	if len(orphans) > 0 {
		return o.openConflict(secTip, pubTip, orphanItems(orphans))
	}
	canon, err := domain.Marshal(mergedDoc)
	if err == nil {
		err = o.cfg.Validator.Validate(canon)
	}
	if err != nil {
		return o.openConflict(secTip, pubTip, []ConflictItem{{
			Kind: KindInvalidResult, Detail: "le résultat de la fusion n'est pas conforme au schéma : " + describe(err)}})
	}

	msg := "Fusion de public dans secure (public@" + pubTip[:8] + ")"
	info, err := o.cfg.Git.MergePublicIntoSecure(ctx, canon, secTip, pubTip, msg, o.cfg.Author)
	if err != nil {
		return Result{}, err
	}
	o.setMerged(info.Hash, pubTip)
	o.record(audit.ActionSyncMerged, fmt.Sprintf("public@%s intégré dans secure@%s", pubTip[:8], info.Hash[:8]))
	o.closeActive("fusion réussie")

	o.refreshSecure(ctx)
	return Result{Outcome: OutcomeMerged, PublicCommit: pubTip, MergeCommit: info.Hash}, nil
}

func (o *Orchestrator) openConflict(secTip, pubTip string, items []ConflictItem) (Result, error) {
	if old, err := o.cfg.Conflicts.Active(); err != nil {
		return Result{}, err
	} else if old != nil {
		if err := o.cfg.Conflicts.Close(old.ID, Closure{Status: ConflictSuperseded, Resolution: "remplacé par un conflit plus récent", At: o.cfg.Clock()}); err != nil {
			return Result{}, err
		}
	}
	c, err := o.cfg.Conflicts.Open(Conflict{SecureTip: secTip, PublicTip: pubTip, Items: items, OpenedAt: o.cfg.Clock()})
	if err != nil {
		return Result{}, err
	}
	o.record(audit.ActionSyncConflict, fmt.Sprintf("%s : fusion de public@%s suspendue (%d point(s))", c.ID, pubTip[:8], len(items)))
	o.setConflict(&c)
	return Result{Outcome: OutcomeConflict, PublicCommit: pubTip, Conflict: &c}, nil
}

func (o *Orchestrator) setMerged(commit, pubTip string) {
	o.smu.Lock()
	o.status.LastMerge = &MergeInfo{Commit: commit, PublicCommit: pubTip, At: o.cfg.Clock()}
	o.smu.Unlock()
}

func (o *Orchestrator) setConflict(c *Conflict) {
	o.smu.Lock()
	o.status.Conflict = c
	o.smu.Unlock()
}

func (o *Orchestrator) closeActive(how string) {
	active, err := o.cfg.Conflicts.Active()
	if err != nil || active == nil {
		return
	}
	if err := o.cfg.Conflicts.Close(active.ID, Closure{Status: ConflictResolved, Resolution: how, At: o.cfg.Clock()}); err == nil {
		o.record(audit.ActionSyncResolved, active.ID+" : "+how)
	}
}

// refreshSecure met à jour le dossier secure : l'ingestion adopte la nouvelle
// base, ou rebase les modifications non validées de l'utilisateur.
func (o *Orchestrator) refreshSecure(ctx context.Context) {
	if _, err := o.cfg.Secure.Ingest(ctx, true); err != nil {
		o.cfg.OnError(fmt.Errorf("mise à jour du dossier secure: %w", err))
	}
}

func orphanItems(orphans []domain.Orphan) []ConflictItem {
	items := make([]ConflictItem, 0, len(orphans))
	for _, o := range orphans {
		it := ConflictItem{NodeID: o.Node.ID, Path: o.Path, AncestorID: o.AncestorID}
		switch o.Reason {
		case domain.OrphanBecameText:
			it.Kind = KindBecameText
			it.Detail = "un nœud public est devenu un nœud texte alors qu'il porte des nœuds secure"
		case domain.OrphanRootReplaced:
			it.Kind = KindRootReplaced
			it.Detail = "la racine publique a été remplacée"
		case domain.OrphanRefDeleted:
			it.Kind = KindReferenceDeleted
			it.Detail = "ce nœud secure référence un nœud qui a disparu (supprimé dans public, ou lui-même en conflit)"
		default:
			it.Kind = KindSecureNodeOrphaned
			it.Detail = "un ancêtre public de ce nœud secure a été supprimé dans public"
		}
		items = append(items, it)
	}
	return items
}

func describe(err error) string {
	var ve *xsd.ValidationError
	if errors.As(err, &ve) {
		m := ve.Messages
		if len(m) > 3 {
			m = m[:3]
		}
		return strings.Join(m, " ; ")
	}
	return err.Error()
}
