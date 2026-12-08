package orchestrator

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/domain/xsd"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
	"github.com/xmlvault/xmlvault/internal/ingest"
)

var (
	ctx   = context.Background()
	carol = gitbackend.Identity{Name: "Carol", Email: "carol@xmlvault.invalid"}
)

type rig struct {
	t         *testing.T
	git       *gitbackend.CLI
	cfg       gitbackend.Config
	pub, sec  *ingest.Service
	log       *audit.Memory
	conflicts *MemoryConflicts
	orchVal   *xsd.Fake
	orch      *Orchestrator
	seed      []byte
}

func newRig(t *testing.T, wrap func(*gitbackend.CLI) gitbackend.Merger) *rig {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git indisponible")
	}
	root := t.TempDir()
	cfg := gitbackend.Config{
		RepoDir:   filepath.Join(root, "vault.git"),
		PublicDir: filepath.Join(root, "work", "public"),
		SecureDir: filepath.Join(root, "work", "secure"),
		Timeout:   30 * time.Second,
	}
	g, err := gitbackend.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d, err := domain.Parse(strings.NewReader(`<catalog><item sku="A"><name>x</name></item><item sku="B"><name>y</name></item></catalog>`), domain.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	domain.Normalize(d, nil, nil, domain.OriginPublic, domain.NewUUID)
	seed, _ := domain.Marshal(d)
	if err := g.Init(ctx, seed); err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, git: g, cfg: cfg, log: &audit.Memory{}, conflicts: NewMemoryConflicts(), orchVal: &xsd.Fake{}, seed: seed}
	val := &xsd.Fake{}
	mk := func(level domain.Origin, dir, branch string, hook func(gitbackend.CommitInfo)) *ingest.Service {
		s, err := ingest.New(ingest.Config{Level: level, Dir: dir, Branch: branch, Git: g, Validator: val, Audit: r.log, OnCommit: hook})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	r.pub = mk(domain.OriginPublic, cfg.PublicDir, "public", func(gitbackend.CommitInfo) {
		if r.orch != nil {
			r.orch.Trigger()
		}
	})
	r.sec = mk(domain.OriginSecure, cfg.SecureDir, "secure", nil)
	var merger gitbackend.Merger = g
	if wrap != nil {
		merger = wrap(g)
	}
	r.orch, err = New(Config{Git: merger, Validator: r.orchVal, Secure: r.sec, Conflicts: r.conflicts, Audit: r.log,
		Interval: time.Hour, OnError: func(err error) { t.Logf("orchestrator: %v", err) }})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) read(dir string) []byte {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "data.xml"))
	if err != nil {
		r.t.Fatal(err)
	}
	return b
}

func (r *rig) write(dir string, b []byte) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "data.xml"), b, 0o660); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) tip(branch string) (string, []byte) {
	r.t.Helper()
	data, c, err := r.git.ReadFile(ctx, branch)
	if err != nil {
		r.t.Fatal(err)
	}
	return c, data
}

func parseDoc(t *testing.T, b []byte) *domain.Document {
	t.Helper()
	d, err := domain.Parse(bytes.NewReader(b), domain.DefaultLimits())
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	return d
}

func marshal(t *testing.T, d *domain.Document) []byte {
	t.Helper()
	b, err := domain.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// mutate modifie le fichier d'un dossier via un document, puis le valide en commit.
func (r *rig) commitVia(svc *ingest.Service, dir string, fn func(*domain.Document), msg string) gitbackend.CommitInfo {
	r.t.Helper()
	d := parseDoc(r.t, r.read(dir))
	fn(d)
	r.write(dir, marshal(r.t, d))
	if _, err := svc.Ingest(ctx, true); err != nil {
		r.t.Fatal(err)
	}
	ci, err := svc.Commit(ctx, ingest.CommitRequest{ExpectedFileHash: svc.Pending().FileHash, Message: msg, Author: carol})
	if err != nil {
		r.t.Fatalf("Commit %q: %v", msg, err)
	}
	return ci
}

func (r *rig) pubCommit(fn func(*domain.Document), msg string) gitbackend.CommitInfo {
	return r.commitVia(r.pub, r.cfg.PublicDir, fn, msg)
}

func (r *rig) secCommit(fn func(*domain.Document), msg string) gitbackend.CommitInfo {
	return r.commitVia(r.sec, r.cfg.SecureDir, fn, msg)
}

func (r *rig) sync() Result {
	r.t.Helper()
	res, err := r.orch.SyncOnce(ctx)
	if err != nil {
		r.t.Fatalf("SyncOnce: %v", err)
	}
	return res
}

func (r *rig) count(action string) int {
	n := 0
	for _, e := range r.log.Events() {
		if e.Action == action {
			n++
		}
	}
	return n
}

func find(n *domain.Node, name string) *domain.Node {
	if n.Name == name {
		return n
	}
	for _, c := range n.Children {
		if f := find(c, name); f != nil {
			return f
		}
	}
	return nil
}

func addNote(item int, text string) func(*domain.Document) {
	return func(d *domain.Document) {
		d.Root.Children[item].Children = append(d.Root.Children[item].Children,
			&domain.Node{Name: "note", ID: domain.NewUUID(), Origin: domain.OriginSecure, Text: text})
	}
}

func TestUpToDateAtStart(t *testing.T) {
	r := newRig(t, nil)
	secBefore, _ := r.tip("secure")
	res := r.sync()
	if res.Outcome != OutcomeUpToDate {
		t.Fatalf("%+v", res)
	}
	if secAfter, _ := r.tip("secure"); secAfter != secBefore {
		t.Fatal("secure modifiée sans raison")
	}
	if st := r.orch.Status(); st.State != "idle" || st.LastMerge != nil {
		t.Fatalf("%+v", st)
	}
}

func TestMergeWithoutConflict(t *testing.T) {
	r := newRig(t, nil)
	pubCommit := r.pubCommit(func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "x-public" }, "x -> x-public")
	pubBefore, _ := r.tip("public")
	secBefore, _ := r.tip("secure")

	res := r.sync()
	if res.Outcome != OutcomeMerged || res.PublicCommit != pubCommit.Hash {
		t.Fatalf("%+v", res)
	}
	secTip, secData := r.tip("secure")
	log, _ := r.git.Log(ctx, "secure", 0, 5)
	if log[0].Hash != secTip || !log[0].IsMerge() || log[0].Parents[0] != secBefore || log[0].Parents[1] != pubCommit.Hash || log[0].Author.Name != "xmlvault-sync" {
		t.Fatalf("%+v", log[0])
	}
	if !strings.Contains(string(secData), "x-public") {
		t.Fatal("changement public absent de secure")
	}
	// le fichier local de secure est mis à jour, et propre
	if !bytes.Equal(r.read(r.cfg.SecureDir), secData) {
		t.Fatalf("fichier local non mis à jour:\n%s", r.read(r.cfg.SecureDir))
	}
	if p := r.sec.Pending(); p.Status != ingest.StatusClean || p.BaseCommit != secTip {
		t.Fatalf("%+v", p)
	}
	// rien ne repart de secure vers public
	if pubAfter, _ := r.tip("public"); pubAfter != pubBefore {
		t.Fatal("public a bougé")
	}
	// idempotent
	if res := r.sync(); res.Outcome != OutcomeUpToDate {
		t.Fatalf("%+v", res)
	}
	if r.count(audit.ActionSyncMerged) != 1 {
		t.Fatalf("%v", r.log.Events())
	}
	if st := r.orch.Status(); st.LastMerge == nil || st.LastMerge.Commit != secTip {
		t.Fatalf("%+v", st)
	}
}

func TestMergeKeepsCommittedSecureNodes(t *testing.T) {
	r := newRig(t, nil)
	r.secCommit(addNote(0, "confidentiel"), "note secure")
	r.pubCommit(func(d *domain.Document) { d.Root.Children[1].Children[0].Text = "y-public" }, "y")
	if res := r.sync(); res.Outcome != OutcomeMerged {
		t.Fatalf("%+v", res)
	}
	_, data := r.tip("secure")
	if !strings.Contains(string(data), "confidentiel") || !strings.Contains(string(data), "y-public") {
		t.Fatalf("%s", data)
	}
	if p := r.sec.Pending(); p.Status != ingest.StatusClean {
		t.Fatalf("%+v", p)
	}
}

func TestSeveralPublicCommitsOneMerge(t *testing.T) {
	r := newRig(t, nil)
	r.pubCommit(func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "v1" }, "v1")
	r.pubCommit(func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "v2" }, "v2")
	last := r.pubCommit(func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "v3" }, "v3")
	before, _ := r.git.Log(ctx, "secure", 0, 50)
	res := r.sync()
	if res.Outcome != OutcomeMerged {
		t.Fatalf("%+v", res)
	}
	after, _ := r.git.Log(ctx, "secure", 0, 50)
	if after[0].Parents[1] != last.Hash {
		t.Fatalf("%+v", after[0])
	}
	merges := 0
	for _, c := range after {
		if c.IsMerge() {
			merges++
		}
	}
	if merges != 1 || len(after) <= len(before) {
		t.Fatalf("merges=%d", merges)
	}
	// les commits publics intermédiaires sont atteignables depuis secure
	for _, c := range []string{last.Hash} {
		if ok, _ := r.git.IsMerged(ctx, c); !ok {
			t.Fatal("non intégré")
		}
	}
}

func TestDeletionWithoutSecureChildrenMerges(t *testing.T) {
	r := newRig(t, nil)
	r.secCommit(addNote(1, "sous B"), "note sous B")
	r.pubCommit(func(d *domain.Document) { d.Root.Children = d.Root.Children[1:] }, "supprime A")
	if res := r.sync(); res.Outcome != OutcomeMerged {
		t.Fatalf("%+v", res)
	}
	_, data := r.tip("secure")
	if strings.Contains(string(data), `sku="A"`) || !strings.Contains(string(data), "sous B") {
		t.Fatalf("%s", data)
	}
}

func TestConflictLeavesSecureIntactThenAutoResolves(t *testing.T) {
	r := newRig(t, nil)
	r.secCommit(addNote(0, "sous A"), "note sous A")
	v0 := r.pubCommit(func(d *domain.Document) { d.Root.Children[1].Children[0].Text = "y2" }, "y2")
	if res := r.sync(); res.Outcome != OutcomeMerged {
		t.Fatalf("%+v", res)
	}
	secTip0, secData0 := r.tip("secure")
	secFile0 := r.read(r.cfg.SecureDir)
	pubBefore, _ := r.tip("public")

	// public supprime A, qui porte une note secure
	r.pubCommit(func(d *domain.Document) { d.Root.Children = d.Root.Children[1:] }, "supprime A")
	pubTip, _ := r.tip("public")
	res := r.sync()
	if res.Outcome != OutcomeConflict || res.Conflict == nil || res.PublicCommit != pubTip {
		t.Fatalf("%+v", res)
	}
	if len(res.Conflict.Items) != 1 || res.Conflict.Items[0].Kind != KindSecureNodeOrphaned || !strings.Contains(res.Conflict.Items[0].Path, "note") {
		t.Fatalf("%+v", res.Conflict)
	}
	// secure et son fichier sont strictement intacts
	if tip, data := r.tip("secure"); tip != secTip0 || !bytes.Equal(data, secData0) {
		t.Fatal("secure modifiée par un conflit")
	}
	if !bytes.Equal(r.read(r.cfg.SecureDir), secFile0) {
		t.Fatal("fichier secure modifié par un conflit")
	}
	if pubAfter, _ := r.tip("public"); pubAfter == pubBefore {
		t.Fatal("test mal construit : public devait avoir avancé")
	}
	if active, _ := r.conflicts.Active(); active == nil || active.ID != res.Conflict.ID || r.count(audit.ActionSyncConflict) != 1 {
		t.Fatalf("%+v", active)
	}
	if st := r.orch.Status(); st.State != "conflict" || st.Conflict == nil {
		t.Fatalf("%+v", st)
	}
	// relancer ne rouvre ni n'audite à nouveau
	again := r.sync()
	if again.Outcome != OutcomeConflict || again.Conflict.ID != res.Conflict.ID || r.count(audit.ActionSyncConflict) != 1 {
		t.Fatalf("%+v", again)
	}
	if len(r.conflicts.All()) != 1 {
		t.Fatal("conflit dupliqué")
	}

	// un commit public qui rétablit A résout le conflit sans intervention
	if _, err := r.pub.Restore(ctx, ingest.RestoreRequest{Version: v0.Hash, Label: "avant suppression", Author: carol}); err != nil {
		t.Fatal(err)
	}
	if res := r.sync(); res.Outcome != OutcomeMerged {
		t.Fatalf("%+v", res)
	}
	if active, _ := r.conflicts.Active(); active != nil {
		t.Fatalf("conflit encore ouvert: %+v", active)
	}
	if r.count(audit.ActionSyncResolved) != 1 {
		t.Fatalf("%v", r.log.Events())
	}
	if st := r.orch.Status(); st.State != "idle" || st.Conflict != nil {
		t.Fatalf("%+v", st)
	}
	_, data := r.tip("secure")
	if !strings.Contains(string(data), "sous A") {
		t.Fatal("la note secure doit avoir survécu")
	}
}

func TestNewConflictSupersedesOldOne(t *testing.T) {
	r := newRig(t, nil)
	r.secCommit(addNote(0, "sous A"), "note")
	r.pubCommit(func(d *domain.Document) { d.Root.Children = d.Root.Children[1:] }, "supprime A")
	first := r.sync()
	r.pubCommit(func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "autre" }, "autre")
	second := r.sync()
	if first.Outcome != OutcomeConflict || second.Outcome != OutcomeConflict || first.Conflict.ID == second.Conflict.ID {
		t.Fatalf("%+v %+v", first, second)
	}
	all := r.conflicts.All()
	if len(all) != 2 || all[0].Status != ConflictSuperseded || all[1].Status != ConflictOpen {
		t.Fatalf("%+v", all)
	}
}

func TestPendingSecureEditsSurviveMerge(t *testing.T) {
	r := newRig(t, nil)
	// modification secure non validée
	d := parseDoc(t, r.read(r.cfg.SecureDir))
	addNote(1, "brouillon")(d)
	r.write(r.cfg.SecureDir, marshal(t, d))
	if _, err := r.sec.Ingest(ctx, true); err != nil {
		t.Fatal(err)
	}
	r.pubCommit(func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "x-public" }, "x")
	if res := r.sync(); res.Outcome != OutcomeMerged {
		t.Fatalf("%+v", res)
	}
	file := string(r.read(r.cfg.SecureDir))
	if !strings.Contains(file, "brouillon") || !strings.Contains(file, "x-public") {
		t.Fatalf("rebase incorrect:\n%s", file)
	}
	p := r.sec.Pending()
	if p.Status != ingest.StatusPending || len(p.Changes) != 1 || p.Changes[0].New.Name != "note" {
		t.Fatalf("%+v", p.Changes)
	}
	_, committed := r.tip("secure")
	if strings.Contains(string(committed), "brouillon") {
		t.Fatal("le brouillon ne doit pas être committé par la fusion")
	}
}

func TestConcurrentSyncOnlyOneMerge(t *testing.T) {
	r := newRig(t, nil)
	r.pubCommit(func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "z" }, "z")
	var wg sync.WaitGroup
	outcomes := make([]Outcome, 8)
	for i := range outcomes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res, err := r.orch.SyncOnce(ctx)
			if err != nil {
				t.Error(err)
			}
			outcomes[i] = res.Outcome
		}(i)
	}
	wg.Wait()
	merged := 0
	for _, o := range outcomes {
		if o == OutcomeMerged {
			merged++
		} else if o != OutcomeUpToDate {
			t.Fatalf("%v", outcomes)
		}
	}
	log, _ := r.git.Log(ctx, "secure", 0, 50)
	merges := 0
	for _, c := range log {
		if c.IsMerge() {
			merges++
		}
	}
	if merged != 1 || merges != 1 {
		t.Fatalf("merged=%d merges=%d", merged, merges)
	}
}

type racyMerger struct {
	*gitbackend.CLI
	once sync.Once
	hook func()
}

func (m *racyMerger) MergePublicIntoSecure(c context.Context, data []byte, secTip, pubTip, msg string, a gitbackend.Identity) (gitbackend.CommitInfo, error) {
	m.once.Do(m.hook) // secure avance entre la lecture et le commit de fusion
	return m.CLI.MergePublicIntoSecure(c, data, secTip, pubTip, msg, a)
}

func TestRetriesWhenSecureAdvancesDuringMerge(t *testing.T) {
	var r *rig
	r = newRig(t, func(g *gitbackend.CLI) gitbackend.Merger {
		return &racyMerger{CLI: g, hook: func() { r.secCommit(addNote(0, "arrivée en cours de fusion"), "concurrent") }}
	})
	r.pubCommit(func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "z" }, "z")
	res := r.sync()
	if res.Outcome != OutcomeMerged {
		t.Fatalf("%+v", res)
	}
	_, data := r.tip("secure")
	if !strings.Contains(string(data), "arrivée en cours de fusion") || !strings.Contains(string(data), ">z<") {
		t.Fatalf("%s", data)
	}
}

func TestIntegrityErrorIsReportedNotMerged(t *testing.T) {
	r := newRig(t, nil)
	// secure contient une modification d'un nœud public (impossible via le service : on contourne)
	secTip, secData := r.tip("secure")
	d := parseDoc(t, secData)
	d.Root.Children[0].Children[0].Text = "corrompu"
	if _, err := r.git.Commit(ctx, "secure", marshal(t, d), secTip, "corruption", carol); err != nil {
		t.Fatal(err)
	}
	corrupted, _ := r.tip("secure")
	r.pubCommit(func(d *domain.Document) { d.Root.Children[1].Children[0].Text = "y2" }, "y2")

	_, err := r.orch.SyncOnce(ctx)
	if !errors.Is(err, domain.ErrInvalidModel) {
		t.Fatalf("err = %v", err)
	}
	if tip, _ := r.tip("secure"); tip != corrupted {
		t.Fatal("secure modifiée malgré l'erreur d'intégrité")
	}
	if st := r.orch.Status(); st.State != "error" || st.LastError == "" || r.count(audit.ActionSyncError) != 1 {
		t.Fatalf("%+v", st)
	}
	if active, _ := r.conflicts.Active(); active != nil {
		t.Fatal("une erreur d'intégrité n'est pas un conflit")
	}
}

func TestInvalidMergeResultOpensConflict(t *testing.T) {
	r := newRig(t, nil)
	r.pubCommit(func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "z" }, "z")
	r.orchVal.Err = &xsd.ValidationError{Messages: []string{"Element 'name': invalide"}}
	secBefore, _ := r.tip("secure")
	res := r.sync()
	if res.Outcome != OutcomeConflict || res.Conflict.Items[0].Kind != KindInvalidResult || !strings.Contains(res.Conflict.Items[0].Detail, "invalide") {
		t.Fatalf("%+v", res)
	}
	if tip, _ := r.tip("secure"); tip != secBefore {
		t.Fatal("secure modifiée")
	}
	r.orchVal.Err = nil // le schéma est corrigé
	// même état (mêmes sommets) : le conflit ouvert n'est pas réévalué tant que rien ne bouge
	if res := r.sync(); res.Outcome != OutcomeConflict {
		t.Fatalf("%+v", res)
	}
	r.pubCommit(func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "z2" }, "z2")
	if res := r.sync(); res.Outcome != OutcomeMerged {
		t.Fatalf("%+v", res)
	}
	if active, _ := r.conflicts.Active(); active != nil {
		t.Fatal("conflit non refermé")
	}
}

// Critère d'acceptation : un commit public sans conflit est fusionné
// automatiquement dans secure et son fichier local est mis à jour.
func TestRunMergesAutomaticallyOnPublicCommit(t *testing.T) {
	r := newRig(t, nil)
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { r.orch.Run(runCtx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	time.Sleep(100 * time.Millisecond) // synchronisation initiale
	r.pubCommit(func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "automatique" }, "auto")

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(string(r.read(r.cfg.SecureDir)), "automatique") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(string(r.read(r.cfg.SecureDir)), "automatique") {
		t.Fatal("secure non mise à jour automatiquement")
	}
	_, data := r.tip("secure")
	if !bytes.Equal(data, r.read(r.cfg.SecureDir)) {
		t.Fatal("fichier local différent du commit")
	}
	if st := r.orch.Status(); st.LastMerge == nil || st.State != "idle" {
		t.Fatalf("%+v", st)
	}
}

func TestPublicNeverMoves(t *testing.T) {
	r := newRig(t, nil)
	r.secCommit(addNote(0, "n"), "note")
	r.pubCommit(func(d *domain.Document) { d.Root.Children[1].Children[0].Text = "q" }, "q")
	pub, _ := r.tip("public")
	r.sync()
	r.pubCommit(func(d *domain.Document) { d.Root.Children = d.Root.Children[1:] }, "supprime A")
	pub2, _ := r.tip("public")
	r.sync() // conflit
	r.sync()
	if tip, _ := r.tip("public"); tip != pub2 || pub2 == pub {
		t.Fatalf("public ne doit bouger que par ses propres commits")
	}
	log, _ := r.git.Log(ctx, "public", 0, 50)
	for _, c := range log {
		if c.IsMerge() || c.Author.Name == "xmlvault-sync" {
			t.Fatalf("commit de fusion dans public: %+v", c)
		}
	}
}

func TestNewValidates(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("config vide acceptée")
	}
}
