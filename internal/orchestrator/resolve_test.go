package orchestrator

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
)

var admin = gitbackend.Identity{Name: "Alice Admin", Email: "alice@xmlvault.invalid"}

const retainedXML = "<!-- conservé : utilisé par un niveau supérieur -->"

// conflicted : note secure sous A, puis public supprime A → conflit ouvert.
func conflicted(t *testing.T) (*rig, *Conflict) {
	t.Helper()
	r := newRig(t, nil)
	r.secCommit(addNote(0, "sous A"), "note sous A")
	r.pubCommit(func(d *domain.Document) { d.Root.Children = d.Root.Children[1:] }, "supprime A")
	res := r.sync()
	if res.Outcome != OutcomeConflict {
		t.Fatalf("%+v", res)
	}
	return r, res.Conflict
}

func noteID(t *testing.T, c *Conflict) string {
	t.Helper()
	if len(c.Items) != 1 || c.Items[0].Kind != KindSecureNodeOrphaned {
		t.Fatalf("%+v", c.Items)
	}
	return c.Items[0].NodeID
}

func (r *rig) resolve(req ResolveRequest) Result {
	r.t.Helper()
	if req.Admin == (gitbackend.Identity{}) {
		req.Admin = admin
	}
	res, err := r.orch.Resolve(ctx, req)
	if err != nil {
		r.t.Fatalf("Resolve: %v", err)
	}
	return res
}

func TestPreviewWritesNothing(t *testing.T) {
	r, c := conflicted(t)
	secTip, secData := r.tip("secure")
	file := r.read(r.cfg.SecureDir)
	p, err := r.orch.Preview(ctx, ResolveRequest{ConflictID: c.ID})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.Before, secData) || !strings.Contains(string(p.After), `vault:retained="true"`) || !strings.Contains(string(p.After), retainedXML) {
		t.Fatalf("%s", p.After)
	}
	if len(p.Decisions) != 1 || p.Decisions[0].Kind != domain.DecideKeep || len(p.Changes) == 0 {
		t.Fatalf("%+v", p)
	}
	if tip, data := r.tip("secure"); tip != secTip || !bytes.Equal(data, secData) || !bytes.Equal(r.read(r.cfg.SecureDir), file) {
		t.Fatal("un aperçu ne doit rien écrire")
	}
	if a, _ := r.conflicts.Active(); a == nil || a.ID != c.ID {
		t.Fatal("le conflit doit rester ouvert")
	}
}

func TestResolveKeep(t *testing.T) {
	r, c := conflicted(t)
	pubBefore, pubData := r.tip("public")
	secBefore, _ := r.tip("secure")
	res := r.resolve(ResolveRequest{ConflictID: c.ID, Decisions: []domain.Decision{{OrphanID: noteID(t, c), Kind: domain.DecideKeep}}, IP: "192.0.2.1"})
	if res.Outcome != OutcomeMerged || res.MergeCommit == "" {
		t.Fatalf("%+v", res)
	}

	// public n'a pas bougé et ne voit rien de secure
	if tip, data := r.tip("public"); tip != pubBefore || !bytes.Equal(data, pubData) || strings.Contains(string(data), "sous A") {
		t.Fatal("public ne doit jamais être modifiée par un arbitrage")
	}
	// commit de fusion signé par l'admin
	log, err := r.git.Log(ctx, "secure", 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	ci := log[0]
	if ci.Hash != res.MergeCommit || ci.Author != admin || !ci.IsMerge() || ci.Parents[0] != secBefore || ci.Parents[1] != pubBefore {
		t.Fatalf("%+v", ci)
	}
	if !strings.Contains(ci.Message, c.ID) || !strings.Contains(ci.Message, "1 conservé(s)") {
		t.Fatal(ci.Message)
	}
	// branche et dossier secure : A conservé, marqué, avec la note
	_, data := r.tip("secure")
	for _, b := range [][]byte{data, r.read(r.cfg.SecureDir)} {
		s := string(b)
		if !strings.Contains(s, "sous A") || !strings.Contains(s, `vault:retained="true"`) || !strings.Contains(s, retainedXML) {
			t.Fatalf("%s", s)
		}
	}
	// conflit fermé et tracé
	got, err := r.conflicts.Get(c.ID)
	if err != nil || got.Status != ConflictResolved || got.ResolvedBy != admin.Name || got.Commit != res.MergeCommit {
		t.Fatalf("%v %+v", err, got)
	}
	var ev *audit.Event
	for _, e := range r.log.Events() {
		if e.Action == audit.ActionConflictArbitrated {
			ev = &e
		}
	}
	if ev == nil || ev.Actor != admin.Name || ev.IP != "192.0.2.1" || strings.Contains(ev.Detail, "sous A") {
		t.Fatalf("%+v", ev)
	}
	if st := r.orch.Status(); st.State != "idle" || st.Conflict != nil || st.LastMerge == nil || st.LastMerge.Commit != res.MergeCommit {
		t.Fatalf("%+v", st)
	}
	if r.sync().Outcome != OutcomeUpToDate {
		t.Fatal("rien ne doit rester à fusionner")
	}

	// les fusions suivantes gardent le nœud conservé, sans nouveau conflit
	r.pubCommit(func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "y-suite" }, "suite")
	if res := r.sync(); res.Outcome != OutcomeMerged {
		t.Fatalf("%+v", res)
	}
	_, data = r.tip("secure")
	if !strings.Contains(string(data), "sous A") || !strings.Contains(string(data), "y-suite") || !strings.Contains(string(data), `vault:retained="true"`) {
		t.Fatalf("%s", data)
	}
}

func TestResolveAcceptDeletion(t *testing.T) {
	r, c := conflicted(t)
	r.resolve(ResolveRequest{ConflictID: c.ID, Decisions: []domain.Decision{{OrphanID: noteID(t, c), Kind: domain.DecideAcceptDeletion}}})
	_, data := r.tip("secure")
	if strings.Contains(string(data), "sous A") || strings.Contains(string(data), `sku="A"`) {
		t.Fatalf("%s", data)
	}
	if strings.Contains(string(r.read(r.cfg.SecureDir)), "sous A") {
		t.Fatal("dossier secure non mis à jour")
	}
}

func TestResolveMove(t *testing.T) {
	r, c := conflicted(t)
	_, pub := r.tip("public")
	itemB := find(parseDoc(t, pub).Root, "item") // A supprimé : le premier item est B
	r.resolve(ResolveRequest{ConflictID: c.ID, Decisions: []domain.Decision{{OrphanID: noteID(t, c), Kind: domain.DecideMove, TargetID: itemB.ID}}})
	_, data := r.tip("secure")
	d := parseDoc(t, data)
	b := d.Root.Children[0]
	if b.Attr("sku") != "B" || b.Children[len(b.Children)-1].Text != "sous A" {
		t.Fatalf("%s", data)
	}
	if strings.Contains(string(data), "retained") {
		t.Fatal("aucun nœud conservé attendu")
	}
}

func TestResolveManual(t *testing.T) {
	r, c := conflicted(t)
	_, pub := r.tip("public")
	// fusion manuelle : la version publique, plus une note de l'admin à la racine
	d := parseDoc(t, pub)
	d.Root.Children = append(d.Root.Children, &domain.Node{Name: "note", Text: "réécrite par admin"})
	manual := marshal(t, d)
	res := r.resolve(ResolveRequest{ConflictID: c.ID, Manual: manual, Message: "Fusion manuelle du conflit"})
	_, data := r.tip("secure")
	if !strings.Contains(string(data), "réécrite par admin") || strings.Contains(string(data), "sous A") {
		t.Fatalf("%s", data)
	}
	got, _ := r.conflicts.Get(c.ID)
	if got.Resolution != "fusion manuelle" || got.Commit != res.MergeCommit {
		t.Fatalf("%+v", got)
	}
	log, _ := r.git.Log(ctx, "secure", 0, 1)
	if log[0].Message != "Fusion manuelle du conflit" {
		t.Fatal(log[0].Message)
	}
	note := find(parseDoc(t, data).Root, "note")
	if note.Origin != domain.OriginSecure {
		t.Fatalf("%+v", note)
	}
}

func TestResolveRejectsInvalidArbitration(t *testing.T) {
	r, c := conflicted(t)
	note := noteID(t, c)
	_, pub := r.tip("public")
	tampered := parseDoc(t, pub)
	tampered.Root.Children[0].Children[0].Text = "public falsifié"
	cases := map[string]ResolveRequest{
		"sans décision":       {ConflictID: c.ID},
		"décision manquante":  {ConflictID: c.ID, Decisions: []domain.Decision{}},
		"les deux formes":     {ConflictID: c.ID, Decisions: []domain.Decision{{OrphanID: note, Kind: domain.DecideKeep}}, Manual: pub},
		"nœud public modifié": {ConflictID: c.ID, Manual: marshal(t, tampered)},
		"xml invalide":        {ConflictID: c.ID, Manual: []byte("<catalog><item>")},
		"dtd":                 {ConflictID: c.ID, Manual: []byte(`<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><catalog>&e;</catalog>`)},
	}
	secTip, _ := r.tip("secure")
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			req.Admin = admin
			if _, err := r.orch.Resolve(ctx, req); !errors.Is(err, domain.ErrDecision) {
				t.Fatalf("%v", err)
			}
		})
	}
	// schéma : le validateur refuse le résultat
	r.orchVal.Err = errors.New("non conforme")
	if _, err := r.orch.Resolve(ctx, ResolveRequest{ConflictID: c.ID, Admin: admin, Decisions: []domain.Decision{{OrphanID: note, Kind: domain.DecideKeep}}}); !errors.Is(err, domain.ErrDecision) {
		t.Fatal(err)
	}
	r.orchVal.Err = nil
	// identité invalide : refusée par gitbackend, rien n'est écrit
	if _, err := r.orch.Resolve(ctx, ResolveRequest{ConflictID: c.ID, Decisions: []domain.Decision{{OrphanID: note, Kind: domain.DecideKeep}}}); err == nil {
		t.Fatal("identité vide acceptée")
	}
	if tip, _ := r.tip("secure"); tip != secTip {
		t.Fatal("secure modifiée par un arbitrage refusé")
	}
	if a, _ := r.conflicts.Active(); a == nil || a.ID != c.ID {
		t.Fatal("le conflit doit rester ouvert")
	}
}

func TestResolveUnknownOrStaleConflict(t *testing.T) {
	r, c := conflicted(t)
	keep := []domain.Decision{{OrphanID: noteID(t, c), Kind: domain.DecideKeep}}
	if _, err := r.orch.Resolve(ctx, ResolveRequest{ConflictID: "conflict-9999", Admin: admin, Decisions: keep}); !errors.Is(err, ErrNoConflict) {
		t.Fatal(err)
	}
	// secure avance pendant que le conflit est ouvert
	r.secCommit(addNote(1, "sous B"), "note sous B")
	if _, err := r.orch.Resolve(ctx, ResolveRequest{ConflictID: c.ID, Admin: admin, Decisions: keep}); !errors.Is(err, ErrConflictStale) {
		t.Fatal(err)
	}
	// la synchronisation remplace le conflit ; l'ancien ne peut plus être tranché
	res := r.sync()
	if res.Outcome != OutcomeConflict || res.Conflict.ID == c.ID {
		t.Fatalf("%+v", res)
	}
	if _, err := r.orch.Resolve(ctx, ResolveRequest{ConflictID: c.ID, Admin: admin, Decisions: keep}); !errors.Is(err, ErrNoConflict) {
		t.Fatal(err)
	}
	r.resolve(ResolveRequest{ConflictID: res.Conflict.ID, Decisions: []domain.Decision{{OrphanID: noteID(t, res.Conflict), Kind: domain.DecideKeep}}})
	_, data := r.tip("secure")
	if !strings.Contains(string(data), "sous A") || !strings.Contains(string(data), "sous B") {
		t.Fatalf("%s", data)
	}
}

func TestSecureUserCannotEditRetainedNode(t *testing.T) {
	r, c := conflicted(t)
	r.resolve(ResolveRequest{ConflictID: c.ID, Decisions: []domain.Decision{{OrphanID: noteID(t, c), Kind: domain.DecideKeep}}})
	_, committed := r.tip("secure")
	before := r.count(audit.ActionChangeReverted)

	d := parseDoc(t, r.read(r.cfg.SecureDir))
	var kept *domain.Node
	for _, n := range d.Root.Children {
		if n.Retained {
			kept = n
		}
	}
	if kept == nil {
		t.Fatal("nœud conservé absent du dossier")
	}
	kept.Attrs = []domain.Attr{{Name: "sku", Value: "Z"}}
	r.write(r.cfg.SecureDir, marshal(t, d))
	if _, err := r.sec.Ingest(ctx, true); err != nil {
		t.Fatal(err)
	}
	if r.count(audit.ActionChangeReverted) != before+1 {
		t.Fatal("annulation non auditée")
	}
	if !bytes.Equal(r.read(r.cfg.SecureDir), committed) {
		t.Fatalf("le fichier doit être restauré :\n%s", r.read(r.cfg.SecureDir))
	}
}

func TestPendingSecureEditsSurviveArbitration(t *testing.T) {
	r, c := conflicted(t)
	// brouillon secure non validé pendant le conflit
	d := parseDoc(t, r.read(r.cfg.SecureDir))
	addNote(1, "brouillon")(d)
	r.write(r.cfg.SecureDir, marshal(t, d))
	if _, err := r.sec.Ingest(ctx, true); err != nil {
		t.Fatal(err)
	}
	r.resolve(ResolveRequest{ConflictID: c.ID, Decisions: []domain.Decision{{OrphanID: noteID(t, c), Kind: domain.DecideKeep}}})
	file := string(r.read(r.cfg.SecureDir))
	if !strings.Contains(file, "brouillon") || !strings.Contains(file, "sous A") || !strings.Contains(file, `vault:retained="true"`) {
		t.Fatalf("rebase incorrect :\n%s", file)
	}
	_, committed := r.tip("secure")
	if strings.Contains(string(committed), "brouillon") {
		t.Fatal("le brouillon ne doit pas être committé par l'arbitrage")
	}
	p := r.sec.Pending()
	if len(p.Changes) != 1 || p.Changes[0].New.Text != "brouillon" {
		t.Fatalf("%+v", p.Changes)
	}
}
