package orchestrator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
)

// Erreurs de l'arbitrage. Une décision invalide est signalée par
// domain.ErrDecision (à tester avec errors.Is).
var (
	// ErrNoConflict : l'identifiant ne désigne pas le conflit ouvert.
	ErrNoConflict = errors.New("orchestrator: ce conflit n'est pas ouvert")
	// ErrConflictStale : une branche a avancé depuis l'ouverture du conflit ;
	// une synchronisation est relancée, qui ouvrira un conflit à jour.
	ErrConflictStale = errors.New("orchestrator: le conflit ne correspond plus à l'état des branches")
)

// ResolveRequest est l'arbitrage d'un conflit par un admin. Exactement une
// des deux formes est utilisée :
//   - Decisions : une décision par nœud secure orphelin (conserver, accepter
//     la suppression, déplacer) ;
//   - Manual : le document secure complet, fusionné à la main. Le serveur y
//     attribue les vault:* ; le squelette public doit rester celui de public.
//
// L'appelant (service admin) garantit que l'identité est celle d'un admin
// authentifié : l'orchestrateur ne fait pas de contrôle d'accès.
type ResolveRequest struct {
	ConflictID string
	Decisions  []domain.Decision
	Manual     []byte
	Message    string // facultatif : message de commit
	Admin      gitbackend.Identity
	IP         string // pour l'audit
}

// Preview est la comparaison avant/après d'un arbitrage, sans rien écrire.
type Preview struct {
	ConflictID string
	Before     []byte            // version actuelle de secure
	After      []byte            // version qui serait committée
	Changes    []domain.Change   // Diff(Before, After)
	Decisions  []domain.Decision // décisions appliquées (proposition par défaut si aucune)
}

type plan struct {
	conflict  *Conflict
	st        *state
	secData   []byte
	canon     []byte
	changes   []domain.Change
	decisions []domain.Decision
	summary   string
}

// Preview calcule le résultat d'un arbitrage sans l'appliquer. Sans décision
// ni document manuel, la proposition par défaut est utilisée (conserver quand
// c'est possible, sinon rattacher au plus proche ancêtre).
func (o *Orchestrator) Preview(ctx context.Context, req ResolveRequest) (Preview, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	p, err := o.plan(ctx, req, true)
	if err != nil {
		return Preview{}, err
	}
	return Preview{ConflictID: p.conflict.ID, Before: p.secData, After: p.canon, Changes: p.changes, Decisions: p.decisions}, nil
}

// Resolve applique l'arbitrage : un commit de fusion (secure, public) signé
// par l'admin, la fermeture du conflit, une entrée d'audit et la mise à jour
// du dossier secure. Rien n'est écrit sur public.
func (o *Orchestrator) Resolve(ctx context.Context, req ResolveRequest) (Result, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if req.Decisions == nil && req.Manual == nil {
		return Result{}, fmt.Errorf("%w: aucune décision", domain.ErrDecision)
	}
	p, err := o.plan(ctx, req, false)
	if err != nil {
		return Result{}, err
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		msg = fmt.Sprintf("Arbitrage %s : %s (public@%s)", p.conflict.ID, p.summary, p.st.pubTip[:8])
	}
	info, err := o.cfg.Git.MergePublicIntoSecure(ctx, p.canon, p.st.secTip, p.st.pubTip, msg, req.Admin)
	if errors.Is(err, gitbackend.ErrBaseMoved) {
		o.Trigger()
		return Result{}, ErrConflictStale
	}
	if err != nil {
		return Result{}, err
	}
	closure := Closure{Status: ConflictResolved, Resolution: p.summary, At: o.cfg.Clock(), By: req.Admin.Name, Commit: info.Hash}
	if err := o.cfg.Conflicts.Close(p.conflict.ID, closure); err != nil {
		// le commit est fait : la prochaine synchronisation constatera
		// « déjà intégré » et refermera le conflit.
		o.cfg.OnError(fmt.Errorf("fermeture de %s: %w", p.conflict.ID, err))
	}
	o.cfg.Audit.Record(audit.Event{Time: o.cfg.Clock(), Actor: req.Admin.Name, Action: audit.ActionConflictArbitrated, Level: "secure", IP: req.IP,
		Detail: fmt.Sprintf("%s : %s, commit secure@%s", p.conflict.ID, p.summary, info.Hash[:8])})
	o.setMerged(info.Hash, p.st.pubTip)
	o.smu.Lock()
	o.status.State, o.status.Conflict, o.status.LastError, o.status.LastCheck = "idle", nil, "", o.cfg.Clock()
	o.smu.Unlock()
	o.refreshSecure(ctx)
	return Result{Outcome: OutcomeMerged, PublicCommit: p.st.pubTip, MergeCommit: info.Hash}, nil
}

// plan construit et vérifie le résultat d'un arbitrage. o.mu doit être tenu.
func (o *Orchestrator) plan(ctx context.Context, req ResolveRequest, defaults bool) (*plan, error) {
	if req.Decisions != nil && req.Manual != nil {
		return nil, fmt.Errorf("%w: décisions et document manuel sont exclusifs", domain.ErrDecision)
	}
	active, err := o.cfg.Conflicts.Active()
	if err != nil {
		return nil, err
	}
	if active == nil || active.ID != req.ConflictID {
		return nil, ErrNoConflict
	}
	pubData, pubTip, secData, secTip, err := o.tips(ctx)
	if err != nil {
		return nil, err
	}
	if pubTip != active.PublicTip || secTip != active.SecureTip {
		o.Trigger()
		return nil, ErrConflictStale
	}
	st, err := o.load(ctx, pubData, pubTip, secData, secTip)
	if err != nil {
		return nil, err
	}
	p := &plan{conflict: active, st: st, secData: secData}

	var res *domain.Document
	if req.Manual != nil {
		res, err = domain.Parse(bytes.NewReader(req.Manual), o.cfg.Limits)
		if err != nil {
			return nil, fmt.Errorf("%w: document manuel : %v", domain.ErrDecision, err)
		}
		if err := domain.PrepareManualResolution(res, st.ours, st.theirs); err != nil {
			return nil, err
		}
		p.summary = "fusion manuelle"
	} else {
		merged, orphans, err := domain.MergePublic(st.base, st.ours, st.theirs)
		if err != nil {
			return nil, fmt.Errorf("orchestrator: fusion impossible (intégrité) : %w", err)
		}
		ds := req.Decisions
		if ds == nil && defaults {
			ds = domain.DefaultDecisions(orphans)
		}
		if err := domain.ResolveOrphans(merged, st.ours, orphans, ds); err != nil {
			return nil, err
		}
		res, p.decisions, p.summary = merged, ds, summarize(ds)
	}
	if err := domain.CheckSecureResult(res, st.theirs); err != nil {
		return nil, err
	}
	if p.canon, err = domain.Marshal(res); err == nil {
		err = o.cfg.Validator.Validate(p.canon)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: résultat non conforme au schéma : %s", domain.ErrDecision, describe(err))
	}
	if p.changes, err = domain.Diff(st.ours, res); err != nil {
		return nil, err
	}
	return p, nil
}

// summarize décrit des décisions par compteurs, sans contenu de nœud.
func summarize(ds []domain.Decision) string {
	var keep, del, move int
	for _, d := range ds {
		switch d.Kind {
		case domain.DecideKeep:
			keep++
		case domain.DecideAcceptDeletion:
			del++
		case domain.DecideMove:
			move++
		}
	}
	var parts []string
	for _, x := range []struct {
		n     int
		label string
	}{{keep, "conservé(s)"}, {del, "suppression(s) acceptée(s)"}, {move, "déplacé(s)"}} {
		if x.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", x.n, x.label))
		}
	}
	if len(parts) == 0 {
		return "aucun nœud à arbitrer"
	}
	return strings.Join(parts, ", ")
}
