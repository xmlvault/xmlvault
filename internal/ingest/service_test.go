package ingest

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/domain/xsd"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
)

var ctx = context.Background()

// seedXML : document de départ, normalisé comme le fera l'appelant d'Init.
func seedXML(t *testing.T) []byte {
	t.Helper()
	d, err := domain.Parse(strings.NewReader(`<catalog><item sku="A"><name>x</name></item><item sku="B"><name>y</name></item></catalog>`), domain.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	domain.Normalize(d, nil, nil, domain.OriginPublic, domain.NewUUID)
	out, err := domain.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type fixture struct {
	git      *gitbackend.CLI
	cfg      gitbackend.Config
	pub, sec *Service
	log      *audit.Memory
	val      *xsd.Fake
	seed     []byte
}

func newFixture(t *testing.T) *fixture {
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
	f := &fixture{git: g, cfg: cfg, log: &audit.Memory{}, val: &xsd.Fake{}, seed: seedXML(t)}
	if err := g.Init(ctx, f.seed); err != nil {
		t.Fatal(err)
	}
	mk := func(level domain.Origin, dir, branch string) *Service {
		s, err := New(Config{Level: level, Dir: dir, Branch: branch, Git: g, Validator: f.val, Audit: f.log})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	f.pub = mk(domain.OriginPublic, cfg.PublicDir, gitbackend.BranchPublic)
	f.sec = mk(domain.OriginSecure, cfg.SecureDir, gitbackend.BranchSecure)
	return f
}

func (f *fixture) write(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "data.xml"), []byte(content), 0o660); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) read(t *testing.T, dir string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "data.xml"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (f *fixture) ingest(t *testing.T, s *Service) Pending {
	t.Helper()
	retry, err := s.Ingest(ctx, true)
	if err != nil || retry {
		t.Fatalf("Ingest: retry=%v err=%v", retry, err)
	}
	return s.Pending()
}

func (f *fixture) actions() []string {
	var a []string
	for _, e := range f.log.Events() {
		a = append(a, e.Action)
	}
	return a
}

func parse(t *testing.T, b []byte) *domain.Document {
	t.Helper()
	d, err := domain.Parse(bytes.NewReader(b), domain.DefaultLimits())
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	return d
}

// commitTo simule un commit en plomberie git, pour les tests.
func (f *fixture) commitTo(t *testing.T, branch string, doc *domain.Document) {
	t.Helper()
	data, err := domain.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	run := func(stdin []byte, args ...string) string {
		cmd := exec.Command("git", append([]string{"--git-dir=" + f.cfg.RepoDir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	blob := run(data, "hash-object", "-w", "--stdin")
	tree := run([]byte("100644 blob "+blob+"\tdata.xml\n"), "mktree")
	parent := run(nil, "rev-parse", "refs/heads/"+branch)
	c := run(nil, "commit-tree", tree, "-p", parent, "-m", "test")
	run(nil, "update-ref", "refs/heads/"+branch, c)
}

func TestNewValidates(t *testing.T) {
	if _, err := New(Config{Level: "admin", Dir: "/x", Branch: "public", Git: nil}); err == nil {
		t.Fatal("config invalide acceptée")
	}
}

func TestCleanAtStart(t *testing.T) {
	f := newFixture(t)
	before := f.read(t, f.cfg.PublicDir)
	p := f.ingest(t, f.pub)
	if p.Status != StatusClean || len(p.Changes) != 0 || p.BaseCommit == "" {
		t.Fatalf("%+v", p)
	}
	if !bytes.Equal(before, f.read(t, f.cfg.PublicDir)) {
		t.Fatal("le fichier a été modifié sans raison")
	}
}

func TestPublicAddNodeGetsIDsAndStaysStable(t *testing.T) {
	f := newFixture(t)
	f.ingest(t, f.pub)
	edited := strings.Replace(string(f.read(t, f.cfg.PublicDir)), "</catalog>", `<item sku="C"><name>z</name></item></catalog>`, 1)
	f.write(t, f.cfg.PublicDir, edited)

	p := f.ingest(t, f.pub)
	if p.Status != StatusPending {
		t.Fatalf("%+v", p)
	}
	added := 0
	for _, c := range p.Changes {
		if c.Kind == domain.Added {
			added++
			if c.New.Origin != domain.OriginPublic || c.New.ID == "" {
				t.Fatalf("%+v", c.New)
			}
		}
	}
	if added != 2 {
		t.Fatalf("2 ajouts attendus (item + name): %d", added)
	}
	// ids écrits dans le fichier
	disk := parse(t, f.read(t, f.cfg.PublicDir))
	third := disk.Root.Children[2]
	if third.ID == "" || third.Origin != domain.OriginPublic {
		t.Fatalf("fichier non normalisé: %+v", third)
	}
	// re-ingestion : rien ne change, ids stables
	p2 := f.ingest(t, f.pub)
	if len(p2.Changes) != 2 || p2.DetectedAt != p.DetectedAt {
		t.Fatalf("%+v", p2)
	}
	// modification suivante du nœud ajouté : même id
	f.write(t, f.cfg.PublicDir, strings.Replace(string(f.read(t, f.cfg.PublicDir)), "<name", "<name lang=\"fr\"", 3))
	p3 := f.ingest(t, f.pub)
	ids := map[string]bool{}
	for _, c := range p3.Changes {
		ids[c.ID] = true
	}
	if !ids[third.ID] {
		t.Fatalf("id du nœud ajouté instable: %+v", p3.Changes)
	}
}

func TestPublicEditWithoutNormalizationKeepsUserBytes(t *testing.T) {
	f := newFixture(t)
	disk := string(f.read(t, f.cfg.PublicDir))
	custom := strings.Replace(disk, ">x<", ">x modifié<", 1) + "\n\n   \n"
	f.write(t, f.cfg.PublicDir, custom)
	p := f.ingest(t, f.pub)
	if p.Status != StatusPending || len(p.Changes) != 1 || p.Changes[0].Kind != domain.Modified {
		t.Fatalf("%+v", p)
	}
	if string(f.read(t, f.cfg.PublicDir)) != custom {
		t.Fatal("les octets de l'utilisateur ont été réécrits sans nécessité")
	}
}

func TestPublicRevertToBaseIsClean(t *testing.T) {
	f := newFixture(t)
	orig := string(f.read(t, f.cfg.PublicDir))
	f.write(t, f.cfg.PublicDir, strings.Replace(orig, ">x<", ">autre<", 1))
	if p := f.ingest(t, f.pub); p.Status != StatusPending {
		t.Fatalf("%+v", p)
	}
	f.write(t, f.cfg.PublicDir, orig)
	if p := f.ingest(t, f.pub); p.Status != StatusClean {
		t.Fatalf("%+v", p)
	}
}

func TestPublicForgedAttributesAreNormalized(t *testing.T) {
	f := newFixture(t)
	disk := string(f.read(t, f.cfg.PublicDir))
	// l'utilisateur public tente de marquer un nœud existant comme secure et d'en forger un autre
	forged := strings.Replace(disk, `vault:origin="public"`, `vault:origin="secure"`, 1)
	forged = strings.Replace(forged, "</catalog>", `<item vault:id="`+domain.NewUUID()+`" vault:origin="secure" vault:retained="true"/></catalog>`, 1)
	f.write(t, f.cfg.PublicDir, forged)
	p := f.ingest(t, f.pub)
	for _, c := range p.Changes {
		if c.New != nil && (c.New.Origin != domain.OriginPublic || c.New.Retained) {
			t.Fatalf("attribut forgé conservé: %+v", c.New)
		}
	}
	for _, line := range strings.Split(string(f.read(t, f.cfg.PublicDir)), "\n") {
		if strings.Contains(line, `"secure"`) || strings.Contains(line, "retained") {
			t.Fatalf("fichier non nettoyé: %s", line)
		}
	}
}

func TestInvalidXMLRetriesThenRejects(t *testing.T) {
	f := newFixture(t)
	good := string(f.read(t, f.cfg.PublicDir))
	f.write(t, f.cfg.PublicDir, good[:len(good)/2]) // écriture partielle
	retry, err := f.pub.Ingest(ctx, false)
	if err != nil || !retry {
		t.Fatalf("retry=%v err=%v", retry, err)
	}
	if f.pub.Pending().Status != StatusClean || len(f.actions()) != 0 {
		t.Fatal("un contenu partiel ne doit rien changer avant la dernière tentative")
	}
	p := f.ingest(t, f.pub)
	if p.Status != StatusRejected || p.Reason == "" || len(p.Changes) != 0 {
		t.Fatalf("%+v", p)
	}
	if got := f.actions(); len(got) != 1 || got[0] != audit.ActionInvalidFile {
		t.Fatalf("audit: %v", got)
	}
	if string(f.read(t, f.cfg.PublicDir)) != good[:len(good)/2] {
		t.Fatal("le fichier de l'utilisateur ne doit pas être touché")
	}
	// stable : pas de ré-audit tant que le fichier ne change pas
	f.ingest(t, f.pub)
	if len(f.actions()) != 1 {
		t.Fatalf("audit répété: %v", f.actions())
	}
	// correction
	f.write(t, f.cfg.PublicDir, good)
	if p := f.ingest(t, f.pub); p.Status != StatusClean {
		t.Fatalf("%+v", p)
	}
}

func TestDTDAndLimitsRejected(t *testing.T) {
	f := newFixture(t)
	f.write(t, f.cfg.PublicDir, `<!DOCTYPE catalog [<!ENTITY x SYSTEM "file:///etc/passwd">]><catalog>&x;</catalog>`)
	if p := f.ingest(t, f.pub); p.Status != StatusRejected {
		t.Fatalf("%+v", p)
	}
	f.write(t, f.cfg.PublicDir, strings.Repeat("<a>", 200)+strings.Repeat("</a>", 200))
	if p := f.ingest(t, f.pub); p.Status != StatusRejected {
		t.Fatalf("%+v", p)
	}
}

func TestXSDInvalidRejected(t *testing.T) {
	f := newFixture(t)
	f.val.Err = &xsd.ValidationError{Messages: []string{"Element 'bogus': non attendu"}}
	f.write(t, f.cfg.PublicDir, strings.Replace(string(f.read(t, f.cfg.PublicDir)), ">x<", ">q<", 1))
	p := f.ingest(t, f.pub)
	if p.Status != StatusRejected || !strings.Contains(p.Reason, "XSD") || !strings.Contains(p.Reason, "bogus") {
		t.Fatalf("%+v", p)
	}
}

func TestTooLargeRejectedOnceOnly(t *testing.T) {
	f := newFixture(t)
	lim := domain.DefaultLimits()
	lim.MaxBytes = 64
	s, err := New(Config{Level: domain.OriginPublic, Dir: f.cfg.PublicDir, Branch: "public", Git: f.git, Validator: f.val, Audit: f.log, Limits: lim})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if p := f.ingest(t, s); p.Status != StatusRejected {
			t.Fatalf("%+v", p)
		}
	}
	if len(f.actions()) != 1 {
		t.Fatalf("audit répété: %v", f.actions())
	}
}

func TestDeletedFileIsRestored(t *testing.T) {
	f := newFixture(t)
	os.Remove(filepath.Join(f.cfg.PublicDir, "data.xml"))
	p := f.ingest(t, f.pub)
	if p.Status != StatusClean || !bytes.Equal(f.read(t, f.cfg.PublicDir), f.seed) {
		t.Fatalf("%+v", p)
	}
	if got := f.actions(); len(got) != 1 || got[0] != audit.ActionFileRestored {
		t.Fatalf("%v", got)
	}
}

// Fuite par lien symbolique : public/data.xml → secure/data.xml.
func TestSymlinkToSecureCannotLeak(t *testing.T) {
	f := newFixture(t)
	secret := `<catalog><secret-node>TOP-SECRET</secret-node></catalog>`
	f.write(t, f.cfg.SecureDir, secret)
	pubFile := filepath.Join(f.cfg.PublicDir, "data.xml")
	os.Remove(pubFile)
	if err := os.Symlink(filepath.Join(f.cfg.SecureDir, "data.xml"), pubFile); err != nil {
		t.Fatal(err)
	}

	p := f.ingest(t, f.pub)
	if p.Status != StatusClean || len(p.Changes) != 0 {
		t.Fatalf("%+v", p)
	}
	if got := f.read(t, f.cfg.PublicDir); strings.Contains(string(got), "SECRET") || !bytes.Equal(got, f.seed) {
		t.Fatalf("contenu inattendu: %s", got)
	}
	if fi, _ := os.Lstat(pubFile); fi.Mode()&os.ModeSymlink != 0 {
		t.Fatal("le lien symbolique est resté")
	}
	if got := string(f.read(t, f.cfg.SecureDir)); got != secret {
		t.Fatalf("le fichier secure a été modifié: %s", got)
	}
	acts := f.actions()
	if len(acts) != 2 || acts[0] != audit.ActionUnsafeFile {
		t.Fatalf("audit: %v", acts)
	}
	for _, e := range f.log.Events() {
		if strings.Contains(e.Detail, "SECRET") {
			t.Fatal("fuite dans l'audit")
		}
	}
}

func TestSecureRevertsPublicChanges(t *testing.T) {
	f := newFixture(t)
	disk := string(f.read(t, f.cfg.SecureDir))
	edited := strings.Replace(disk, ">x<", ">piraté<", 1)                                                 // nœud public
	edited = strings.Replace(edited, "</catalog>", `<item sku="S"><name>mien</name></item></catalog>`, 1) // nœud secure
	f.write(t, f.cfg.SecureDir, edited)

	p := f.ingest(t, f.sec)
	if p.Status != StatusPending || p.Reverted != 1 {
		t.Fatalf("%+v", p)
	}
	for _, c := range p.Changes {
		if c.Kind != domain.Added || c.New.Origin != domain.OriginSecure {
			t.Fatalf("seuls des ajouts secure attendus: %+v", c)
		}
	}
	onDisk := string(f.read(t, f.cfg.SecureDir))
	if strings.Contains(onDisk, "piraté") || !strings.Contains(onDisk, "mien") || !strings.Contains(onDisk, ">x<") {
		t.Fatalf("fichier local incorrect:\n%s", onDisk)
	}
	acts := f.actions()
	if len(acts) != 1 || acts[0] != audit.ActionChangeReverted {
		t.Fatalf("audit: %v", acts)
	}
	// réingestion stable
	if p2 := f.ingest(t, f.sec); p2.Reverted != 1 && len(p2.Changes) != len(p.Changes) {
		t.Fatalf("%+v", p2)
	}
	if len(f.actions()) != 1 {
		t.Fatalf("audit répété: %v", f.actions())
	}
}

func TestSecureDeletingPublicNodeIsRestored(t *testing.T) {
	f := newFixture(t)
	doc := parse(t, f.read(t, f.cfg.SecureDir))
	doc.Root.Children = doc.Root.Children[1:] // supprime le premier item public
	out, _ := domain.Marshal(doc)
	f.write(t, f.cfg.SecureDir, string(out))
	p := f.ingest(t, f.sec)
	if p.Status != StatusClean || p.Reverted == 0 {
		t.Fatalf("%+v", p)
	}
	if !bytes.Equal(f.read(t, f.cfg.SecureDir), f.seed) {
		t.Fatalf("fichier non restauré:\n%s", f.read(t, f.cfg.SecureDir))
	}
}

func TestSecureMayDeleteItsOwnNode(t *testing.T) {
	f := newFixture(t)
	// commit secure contenant un nœud secure
	d := parse(t, f.seed)
	d.Root.Children = append(d.Root.Children, &domain.Node{Name: "note", ID: domain.NewUUID(), Origin: domain.OriginSecure, Text: "n"})
	f.commitTo(t, "secure", d)
	f.write(t, f.cfg.SecureDir, string(mustMarshal(t, d)))
	if p := f.ingest(t, f.sec); p.Status != StatusClean {
		t.Fatalf("%+v", p)
	}
	d.Root.Children = d.Root.Children[:2] // l'utilisateur supprime sa note
	f.write(t, f.cfg.SecureDir, string(mustMarshal(t, d)))
	p := f.ingest(t, f.sec)
	if p.Status != StatusPending || p.Reverted != 0 || len(p.Changes) != 1 || p.Changes[0].Kind != domain.Removed {
		t.Fatalf("%+v", p)
	}
}

func mustMarshal(t *testing.T, d *domain.Document) []byte {
	t.Helper()
	b, err := domain.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBaselineChangeResetsPendingState(t *testing.T) {
	f := newFixture(t)
	f.write(t, f.cfg.PublicDir, strings.Replace(string(f.read(t, f.cfg.PublicDir)), ">x<", ">z<", 1))
	if p := f.ingest(t, f.pub); p.Status != StatusPending {
		t.Fatalf("%+v", p)
	}
	// le contenu du fichier est committé : la référence avance
	f.commitTo(t, "public", parse(t, f.read(t, f.cfg.PublicDir)))
	p := f.ingest(t, f.pub)
	if p.Status != StatusClean || len(p.Changes) != 0 {
		t.Fatalf("%+v", p)
	}
}

func TestGitDriftSurfacesAsError(t *testing.T) {
	f := newFixture(t)
	cmd := exec.Command("git", "-C", f.cfg.PublicDir, "checkout", "--detach")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if _, err := f.pub.Ingest(ctx, true); !errors.Is(err, gitbackend.ErrBranchDrift) {
		t.Fatalf("err = %v", err)
	}
}
