// Package audit définit l'interface du journal d'audit. L'implémentation
// persistante, en ajout seul, est store.Audit ; Memory sert aux tests.
package audit

import (
	"context"
	"sync"
	"time"
)

// Actions auditées par la chaîne d'ingestion.
const (
	ActionChangeReverted = "change_reverted" // modification d'un nœud public annulée dans secure
	ActionFileRestored   = "file_restored"   // data.xml absent ou non conforme, restauré depuis la branche
	ActionInvalidFile    = "invalid_file"    // XML mal formé, hors limites ou non conforme au XSD
	ActionUnsafeFile     = "unsafe_file"     // lien symbolique, lien dur, fichier non régulier

	ActionOrphanReattached   = "secure_node_reattached"   // nœud secure non validé rattaché après suppression en amont
	ActionSyncMerged         = "sync_merged"              // public fusionné dans secure
	ActionSyncConflict       = "sync_conflict"            // fusion suspendue, conflit ouvert
	ActionSyncResolved       = "sync_conflict_resolved"   // conflit refermé automatiquement
	ActionConflictArbitrated = "sync_conflict_arbitrated" // conflit tranché par un admin (commit)
	ActionSyncError          = "sync_error"               // erreur d'intégrité ou d'exécution de la synchronisation

	ActionCommit          = "commit"           // modification validée par un utilisateur
	ActionFileSaved       = "file_saved"       // fichier enregistré depuis l'éditeur web
	ActionTagCreated      = "tag_created"      // version nommée
	ActionVersionRestored = "version_restored" // restauration d'une version
	ActionAccessDenied    = "access_denied"    // requête hors périmètre ou vers une route inexistante
)

// Event est une entrée du journal. Detail ne doit jamais contenir de contenu
// de fichier ni de donnée sensible.
type Event struct {
	Time   time.Time
	Actor  string // "system" pour les événements du serveur
	Action string
	Level  string // "public" ou "secure"
	Detail string
	IP     string
}

// Logger enregistre un événement ; il ne doit jamais bloquer longtemps.
type Logger interface {
	Record(Event)
}

// Query filtre la consultation du journal.
type Query struct {
	Offset, Limit int    // Limit <= 0 : 100 ; maximum 1000
	Actor         string // exact
	Action        string // exact
	Level         string // exact
	Since, Until  time.Time
}

// Reader consulte le journal, du plus récent au plus ancien.
type Reader interface {
	List(ctx context.Context, q Query) ([]Event, error)
}

// Memory conserve les événements en mémoire.
type Memory struct {
	mu     sync.Mutex
	events []Event
}

func (m *Memory) Record(e Event) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, e)
}

// Events retourne une copie des événements.
func (m *Memory) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.events...)
}

// Nop ignore tout.
type Nop struct{}

func (Nop) Record(Event) {}
