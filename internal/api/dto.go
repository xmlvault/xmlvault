package api

import (
	"time"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/auth"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
	"github.com/xmlvault/xmlvault/internal/ingest"
	"github.com/xmlvault/xmlvault/internal/orchestrator"
	"github.com/xmlvault/xmlvault/internal/serviceadmin"
	"github.com/xmlvault/xmlvault/internal/servicesecure"
)

// Formats JSON de l'API (voir openapi.json). Les types internes ne sont
// jamais sérialisés directement : un champ ajouté plus tard ne peut pas
// fuiter par accident.

func tp(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

type identityDTO struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

func identity(i gitbackend.Identity) identityDTO { return identityDTO{Name: i.Name, Email: i.Email} }

type commitDTO struct {
	Hash    string      `json:"hash"`
	Parents []string    `json:"parents"`
	Author  identityDTO `json:"author"`
	Time    *time.Time  `json:"time,omitempty"`
	Message string      `json:"message"`
}

func commit(c gitbackend.CommitInfo) commitDTO {
	p := c.Parents
	if p == nil {
		p = []string{}
	}
	return commitDTO{Hash: c.Hash, Parents: p, Author: identity(c.Author), Time: tp(c.Time), Message: c.Message}
}

type tagDTO struct {
	Name    string      `json:"name"`
	Commit  string      `json:"commit"`
	Tagger  identityDTO `json:"tagger"`
	Time    *time.Time  `json:"time,omitempty"`
	Message string      `json:"message"`
}

func tag(t gitbackend.TagInfo) tagDTO {
	return tagDTO{Name: t.Name, Commit: t.Commit, Tagger: identity(t.Tagger), Time: tp(t.Time), Message: t.Message}
}

type attrDTO struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// nodeDTO : contenu propre d'un nœud, sans ses enfants.
type nodeDTO struct {
	Name     string    `json:"name"`
	Origin   string    `json:"origin"`
	Retained bool      `json:"retained,omitempty"`
	Attrs    []attrDTO `json:"attrs"`
	Text     string    `json:"text,omitempty"`
	Comments []string  `json:"comments,omitempty"`
}

func node(n *domain.Node) *nodeDTO {
	if n == nil {
		return nil
	}
	d := &nodeDTO{Name: n.Name, Origin: string(n.Origin), Retained: n.Retained, Attrs: []attrDTO{}, Text: n.Text, Comments: n.Comments}
	for _, a := range n.Attrs {
		d.Attrs = append(d.Attrs, attrDTO{Name: a.Name, Value: a.Value})
	}
	return d
}

type changeDTO struct {
	Kind     string   `json:"kind"`
	ID       string   `json:"id"`
	ParentID string   `json:"parentId,omitempty"`
	Path     string   `json:"path"`
	Origin   string   `json:"origin"`
	Root     bool     `json:"root,omitempty"`
	Old      *nodeDTO `json:"old,omitempty"`
	New      *nodeDTO `json:"new,omitempty"`
}

func changes(cs []domain.Change) []changeDTO {
	out := make([]changeDTO, 0, len(cs))
	for _, c := range cs {
		out = append(out, changeDTO{Kind: string(c.Kind), ID: c.ID, ParentID: c.ParentID, Path: c.Path, Origin: string(c.Origin), Root: c.Root, Old: node(c.Old), New: node(c.New)})
	}
	return out
}

type pendingDTO struct {
	Status     string      `json:"status"`
	BaseCommit string      `json:"baseCommit,omitempty"`
	FileHash   string      `json:"fileHash,omitempty"`
	Changes    []changeDTO `json:"changes"`
	Reverted   int         `json:"reverted"`
	Reason     string      `json:"reason,omitempty"`
	DetectedAt *time.Time  `json:"detectedAt,omitempty"`
}

// fileDTO : le fichier du dossier, pour l'éditeur web.
type fileDTO struct {
	Name    string `json:"name"`
	Content string `json:"content"`
	Hash    string `json:"hash"`
}

func workingFile(f ingest.WorkingFile) fileDTO {
	return fileDTO{Name: f.Name, Content: string(f.Content), Hash: f.Hash}
}

// savedDTO : réponse à un enregistrement depuis l'éditeur web.
type savedDTO struct {
	File    fileDTO    `json:"file"`
	Pending pendingDTO `json:"pending"`
}

func pending(p ingest.Pending) pendingDTO {
	return pendingDTO{Status: string(p.Status), BaseCommit: p.BaseCommit, FileHash: p.FileHash, Changes: changes(p.Changes),
		Reverted: p.Reverted, Reason: p.Reason, DetectedAt: tp(p.DetectedAt)}
}

type restoreDTO struct {
	Commit  commitDTO   `json:"commit"`
	Skipped []changeDTO `json:"skipped"`
}

type secureSyncDTO struct {
	State            string     `json:"state"`
	LastCheck        *time.Time `json:"lastCheck,omitempty"`
	LastMergeAt      *time.Time `json:"lastMergeAt,omitempty"`
	LastMergeCommit  string     `json:"lastMergeCommit,omitempty"`
	ConflictOpen     bool       `json:"conflictOpen"`
	ConflictID       string     `json:"conflictId,omitempty"`
	ConflictOpenedAt *time.Time `json:"conflictOpenedAt,omitempty"`
	ConflictPoints   int        `json:"conflictPoints"`
}

func secureSync(v servicesecure.SyncView) secureSyncDTO {
	return secureSyncDTO{State: v.State, LastCheck: tp(v.LastCheck), LastMergeAt: tp(v.LastMergeAt), LastMergeCommit: v.LastMergeCommit,
		ConflictOpen: v.ConflictOpen, ConflictID: v.ConflictID, ConflictOpenedAt: tp(v.ConflictOpenedAt), ConflictPoints: v.ConflictPoints}
}

type conflictItemDTO struct {
	Kind       string `json:"kind"`
	NodeID     string `json:"nodeId,omitempty"`
	Path       string `json:"path,omitempty"`
	AncestorID string `json:"ancestorId,omitempty"`
	Detail     string `json:"detail"`
}

type conflictDTO struct {
	ID         string            `json:"id"`
	Status     string            `json:"status"`
	SecureTip  string            `json:"secureTip"`
	PublicTip  string            `json:"publicTip"`
	OpenedAt   *time.Time        `json:"openedAt,omitempty"`
	ClosedAt   *time.Time        `json:"closedAt,omitempty"`
	Resolution string            `json:"resolution,omitempty"`
	ResolvedBy string            `json:"resolvedBy,omitempty"`
	Commit     string            `json:"commit,omitempty"`
	Items      []conflictItemDTO `json:"items"`
}

func conflict(c orchestrator.Conflict) conflictDTO {
	d := conflictDTO{ID: c.ID, Status: string(c.Status), SecureTip: c.SecureTip, PublicTip: c.PublicTip, OpenedAt: tp(c.OpenedAt), ClosedAt: tp(c.ClosedAt),
		Resolution: c.Resolution, ResolvedBy: c.ResolvedBy, Commit: c.Commit, Items: []conflictItemDTO{}}
	for _, it := range c.Items {
		d.Items = append(d.Items, conflictItemDTO{Kind: string(it.Kind), NodeID: it.NodeID, Path: it.Path, AncestorID: it.AncestorID, Detail: it.Detail})
	}
	return d
}

type mergeDTO struct {
	Commit       string     `json:"commit"`
	PublicCommit string     `json:"publicCommit"`
	At           *time.Time `json:"at,omitempty"`
}

type adminSyncDTO struct {
	State     string       `json:"state"`
	LastCheck *time.Time   `json:"lastCheck,omitempty"`
	LastMerge *mergeDTO    `json:"lastMerge,omitempty"`
	Conflict  *conflictDTO `json:"conflict,omitempty"`
	LastError string       `json:"lastError,omitempty"`
}

func adminSync(s orchestrator.Status) adminSyncDTO {
	d := adminSyncDTO{State: s.State, LastCheck: tp(s.LastCheck), LastError: s.LastError}
	if s.LastMerge != nil {
		d.LastMerge = &mergeDTO{Commit: s.LastMerge.Commit, PublicCommit: s.LastMerge.PublicCommit, At: tp(s.LastMerge.At)}
	}
	if s.Conflict != nil {
		c := conflict(*s.Conflict)
		d.Conflict = &c
	}
	return d
}

type decisionDTO struct {
	NodeID   string `json:"nodeId"`
	Kind     string `json:"kind"`
	TargetID string `json:"targetId,omitempty"`
}

func decisionsIn(ds []decisionDTO) []domain.Decision {
	if ds == nil {
		return nil
	}
	out := make([]domain.Decision, 0, len(ds))
	for _, d := range ds {
		out = append(out, domain.Decision{OrphanID: d.NodeID, Kind: domain.DecisionKind(d.Kind), TargetID: d.TargetID})
	}
	return out
}

func decisionsOut(ds []domain.Decision) []decisionDTO {
	out := make([]decisionDTO, 0, len(ds))
	for _, d := range ds {
		out = append(out, decisionDTO{NodeID: d.OrphanID, Kind: string(d.Kind), TargetID: d.TargetID})
	}
	return out
}

type previewDTO struct {
	ConflictID string        `json:"conflictId"`
	Before     string        `json:"before"`
	After      string        `json:"after"`
	Changes    []changeDTO   `json:"changes"`
	Decisions  []decisionDTO `json:"decisions"`
	AfterFile  string        `json:"afterFile,omitempty"` // After au format des dossiers (draw.io)
}

type resultDTO struct {
	Outcome      string `json:"outcome"`
	PublicCommit string `json:"publicCommit,omitempty"`
	MergeCommit  string `json:"mergeCommit,omitempty"`
}

type userDTO struct {
	ID           int64      `json:"id"`
	Username     string     `json:"username"`
	DisplayName  string     `json:"displayName"`
	Email        string     `json:"email"`
	Role         string     `json:"role"`
	Disabled     bool       `json:"disabled"`
	FailedLogins int        `json:"failedLogins"`
	LockedUntil  *time.Time `json:"lockedUntil,omitempty"`
	CreatedAt    *time.Time `json:"createdAt,omitempty"`
	UpdatedAt    *time.Time `json:"updatedAt,omitempty"`
}

func user(u auth.User) userDTO {
	return userDTO{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Email: u.Email, Role: string(u.Role), Disabled: u.Disabled,
		FailedLogins: u.FailedLogins, LockedUntil: tp(u.LockedUntil), CreatedAt: tp(u.CreatedAt), UpdatedAt: tp(u.UpdatedAt)}
}

type auditDTO struct {
	Time   *time.Time `json:"time,omitempty"`
	Actor  string     `json:"actor"`
	Action string     `json:"action"`
	Level  string     `json:"level"`
	Detail string     `json:"detail"`
	IP     string     `json:"ip,omitempty"`
}

func auditEvent(e audit.Event) auditDTO {
	return auditDTO{Time: tp(e.Time), Actor: e.Actor, Action: e.Action, Level: e.Level, Detail: e.Detail, IP: e.IP}
}

type watcherDTO struct {
	Level     string     `json:"level"`
	Running   bool       `json:"running"`
	Runs      int64      `json:"runs"`
	LastRun   *time.Time `json:"lastRun,omitempty"`
	LastError string     `json:"lastError,omitempty"`
	ErrorAt   *time.Time `json:"errorAt,omitempty"`
}

func watcher(w serviceadmin.WatcherState) watcherDTO {
	return watcherDTO{Level: w.Level, Running: w.Running, Runs: w.Runs, LastRun: tp(w.LastRun), LastError: w.LastError, ErrorAt: tp(w.ErrorAt)}
}

type meDTO struct {
	Username    string   `json:"username"`
	DisplayName string   `json:"displayName"`
	Email       string   `json:"email"`
	Role        string   `json:"role"`
	Areas       []string `json:"areas"` // "public", "secure", "admin"
	CSRF        string   `json:"csrf"`
	DrawioURL   string   `json:"drawioUrl,omitempty"` // éditeur draw.io intégré (origine), si configuré
}
