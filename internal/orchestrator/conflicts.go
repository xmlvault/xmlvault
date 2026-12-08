package orchestrator

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// ConflictKind classe un point de blocage d'une fusion.
type ConflictKind string

const (
	// KindSecureNodeOrphaned : un nœud secure a perdu son ancêtre public
	// (supprimé dans public). C'est le cas typique.
	KindSecureNodeOrphaned ConflictKind = "secure_node_orphaned"
	// KindBecameText : un nœud public portant des enfants secure est devenu un nœud texte.
	KindBecameText ConflictKind = "public_node_became_text"
	// KindReferenceDeleted : un nœud secure référence (flèche draw.io) un nœud
	// supprimé dans public, ou un autre nœud secure orphelin.
	KindReferenceDeleted ConflictKind = "secure_reference_broken"
	// KindRootReplaced : la racine publique a été remplacée.
	KindRootReplaced ConflictKind = "root_replaced"
	// KindInvalidResult : le résultat de la fusion n'est pas conforme au XSD.
	KindInvalidResult ConflictKind = "invalid_result"
)

// ConflictItem décrit un point précis du conflit. Réservé à l'admin : il
// peut citer des chemins de nœuds secure.
type ConflictItem struct {
	Kind       ConflictKind
	NodeID     string // nœud secure concerné
	Path       string // chemin du nœud dans secure
	AncestorID string // nœud public supprimé ou devenu texte, ou nœud référencé disparu
	Detail     string
}

// ConflictStatus : cycle de vie d'un conflit.
type ConflictStatus string

const (
	ConflictOpen       ConflictStatus = "open"
	ConflictResolved   ConflictStatus = "resolved"
	ConflictSuperseded ConflictStatus = "superseded" // remplacé par un conflit plus récent
)

// Conflict est une fusion suspendue. SecureTip et PublicTip identifient l'état
// exact qui a été tenté : tant qu'ils ne changent pas, rien n'est rouvert.
type Conflict struct {
	ID         string
	SecureTip  string
	PublicTip  string
	Items      []ConflictItem
	Status     ConflictStatus
	OpenedAt   time.Time
	ClosedAt   time.Time
	Resolution string // résumé de la résolution, sans contenu de nœud
	ResolvedBy string // admin ayant arbitré ; vide si résolu automatiquement
	Commit     string // commit secure qui a refermé le conflit, s'il y en a un
}

// Closure décrit la fermeture d'un conflit.
type Closure struct {
	Status     ConflictStatus // ConflictResolved ou ConflictSuperseded
	Resolution string
	At         time.Time
	By         string
	Commit     string
}

// Erreurs des ConflictStore.
var (
	ErrConflictNotFound = errors.New("conflit inconnu")
	ErrConflictClosed   = errors.New("conflit déjà fermé")
)

// ConflictStore conserve les conflits (internal/store : SQLite). Au plus un
// conflit est ouvert à la fois.
type ConflictStore interface {
	// Open enregistre un conflit ouvert et lui attribue un ID.
	Open(c Conflict) (Conflict, error)
	// Close referme un conflit ouvert.
	Close(id string, cl Closure) error
	// Active retourne le conflit ouvert, ou nil.
	Active() (*Conflict, error)
	// Get retourne un conflit ; ErrConflictNotFound s'il n'existe pas.
	Get(id string) (*Conflict, error)
	// List retourne les conflits, du plus récent au plus ancien.
	List(offset, limit int) ([]Conflict, error)
}

func (c Conflict) clone() Conflict {
	c.Items = append([]ConflictItem(nil), c.Items...)
	return c
}

// MemoryConflicts est un ConflictStore en mémoire.
type MemoryConflicts struct {
	mu   sync.Mutex
	seq  int
	list []Conflict
}

func NewMemoryConflicts() *MemoryConflicts { return &MemoryConflicts{} }

func (m *MemoryConflicts) Open(c Conflict) (Conflict, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.list {
		if x.Status == ConflictOpen {
			return Conflict{}, errors.New("un conflit est déjà ouvert")
		}
	}
	m.seq++
	c.ID = fmt.Sprintf("conflict-%04d", m.seq)
	c.Status = ConflictOpen
	c.Items = append([]ConflictItem(nil), c.Items...)
	m.list = append(m.list, c)
	return c, nil
}

func (m *MemoryConflicts) Close(id string, cl Closure) error {
	if cl.Status != ConflictResolved && cl.Status != ConflictSuperseded {
		return fmt.Errorf("statut de fermeture invalide %q", cl.Status)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.list {
		if m.list[i].ID == id {
			if m.list[i].Status != ConflictOpen {
				return ErrConflictClosed
			}
			c := &m.list[i]
			c.Status, c.Resolution, c.ClosedAt, c.ResolvedBy, c.Commit = cl.Status, cl.Resolution, cl.At, cl.By, cl.Commit
			return nil
		}
	}
	return ErrConflictNotFound
}

func (m *MemoryConflicts) Get(id string) (*Conflict, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.list {
		if m.list[i].ID == id {
			c := m.list[i].clone()
			return &c, nil
		}
	}
	return nil, ErrConflictNotFound
}

func (m *MemoryConflicts) List(offset, limit int) ([]Conflict, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Conflict
	for i := len(m.list) - 1 - offset; i >= 0 && (limit <= 0 || len(out) < limit); i-- {
		out = append(out, m.list[i].clone())
	}
	return out, nil
}

func (m *MemoryConflicts) Active() (*Conflict, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.list {
		if m.list[i].Status == ConflictOpen {
			c := m.list[i].clone()
			return &c, nil
		}
	}
	return nil, nil
}

// All retourne tous les conflits, y compris fermés (tests, journal).
func (m *MemoryConflicts) All() []Conflict {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Conflict, 0, len(m.list))
	for _, c := range m.list {
		out = append(out, c.clone())
	}
	return out
}
