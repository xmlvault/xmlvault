package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/xmlvault/xmlvault/internal/domain"
)

const adminPW = "mot de passe administrateur"

func config(t *testing.T, dir string) Config {
	t.Helper()
	pw := filepath.Join(t.TempDir(), "pw")
	os.WriteFile(pw, []byte(adminPW+"\n"), 0o600)
	return Config{DataDir: dir, SchemaPath: "../../examples/catalog.xsd", SeedPath: "../../examples/data.xml",
		BootstrapAdmin: "admin", BootstrapPasswordFile: pw, Logf: t.Logf}
}

type browser struct {
	t    *testing.T
	base string
	c    *http.Client
	csrf string
}

func (b *browser) do(method, path string, body any) (int, []byte) {
	b.t.Helper()
	var rd io.Reader
	if body != nil {
		j, _ := json.Marshal(body)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, b.base+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if b.csrf != "" {
		req.Header.Set("X-CSRF-Token", b.csrf)
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, out
}

func (b *browser) json(method, path string, body, into any) {
	b.t.Helper()
	code, out := b.do(method, path, body)
	if code >= 300 {
		b.t.Fatalf("%s %s : %d %s", method, path, code, out)
	}
	if into != nil {
		if err := json.Unmarshal(out, into); err != nil {
			b.t.Fatal(err)
		}
	}
}

func login(t *testing.T, ts *httptest.Server, user, pw string) *browser {
	jar, _ := cookiejar.New(nil)
	c := *ts.Client()
	c.Jar = jar
	b := &browser{t: t, base: ts.URL, c: &c}
	var me struct{ CSRF string }
	b.json("POST", "/api/v1/auth/login", map[string]string{"username": user, "password": pw}, &me)
	b.csrf = me.CSRF
	return b
}

func editFile(t *testing.T, path string, fn func(*domain.Document)) {
	t.Helper()
	raw, _ := os.ReadFile(path)
	d, err := domain.Parse(bytes.NewReader(raw), domain.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	fn(d)
	out, _ := domain.Marshal(d)
	os.WriteFile(path, out, 0o660)
}

func TestEndToEndWithRealSchema(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git indisponible")
	}
	ctx := context.Background()
	dir := t.TempDir()
	a, err := New(ctx, config(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	p := a.paths
	for path, want := range map[string]os.FileMode{p.State: 0o700, p.Key: 0o600, p.DB: 0o600, p.Repo: 0o700} {
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != want {
			t.Fatalf("%s : %v %v", path, err, st.Mode())
		}
	}
	for _, path := range []string{p.Public, p.Secure, filepath.Join(p.Secure, "data.xml"), filepath.Join(p.Public, "data.xml")} {
		if st, _ := os.Stat(path); st.Mode().Perm()&0o007 != 0 {
			t.Fatalf("%s accessible aux autres : %v", path, st.Mode())
		}
	}
	ts := httptest.NewTLSServer(a.Handler())
	defer ts.Close()

	adm := login(t, ts, "admin", adminPW)
	adm.json("POST", "/api/v1/admin/users", map[string]string{"username": "ursula", "role": "user", "password": adminPW}, nil)
	adm.json("POST", "/api/v1/admin/users", map[string]string{"username": "sam", "role": "secure_user", "password": adminPW}, nil)
	u, s := login(t, ts, "ursula", adminPW), login(t, ts, "sam", adminPW)

	// secure : une note sous A
	editFile(t, filepath.Join(p.Secure, "data.xml"), func(d *domain.Document) {
		d.Root.Children[0].Children = append(d.Root.Children[0].Children, &domain.Node{Name: "note", Text: "confidentiel"})
	})
	var pend struct{ Status, FileHash string }
	s.json("POST", "/api/v1/secure/pending/rescan", nil, &pend)
	if pend.Status != "pending" {
		t.Fatalf("%+v", pend)
	}
	s.json("POST", "/api/v1/secure/commits", map[string]string{"fileHash": pend.FileHash, "message": "note"}, nil)

	// public : un fichier non conforme au schéma est rejeté
	pubFile := filepath.Join(p.Public, "data.xml")
	good, _ := os.ReadFile(pubFile)
	os.WriteFile(pubFile, []byte(`<catalog><item><name>sans sku</name></item></catalog>`), 0o660)
	u.json("POST", "/api/v1/public/pending/rescan", nil, &pend)
	if pend.Status != "rejected" {
		t.Fatalf("XSD : %+v", pend)
	}
	os.WriteFile(pubFile, good, 0o660)

	// public : suppression de A → conflit, tranché par l'admin (conservation)
	editFile(t, pubFile, func(d *domain.Document) { d.Root.Children = d.Root.Children[1:] })
	u.json("POST", "/api/v1/public/pending/rescan", nil, &pend)
	u.json("POST", "/api/v1/public/commits", map[string]string{"fileHash": pend.FileHash, "message": "supprime A"}, nil)
	if _, err := a.orch.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	var st struct{ Conflict *struct{ ID string } }
	adm.json("GET", "/api/v1/admin/sync", nil, &st)
	if st.Conflict == nil {
		t.Fatal("conflit attendu")
	}
	var pv struct{ Decisions []map[string]string }
	adm.json("POST", "/api/v1/admin/conflicts/"+st.Conflict.ID+"/preview", map[string]any{}, &pv)
	adm.json("POST", "/api/v1/admin/conflicts/"+st.Conflict.ID+"/resolve", map[string]any{"decisions": pv.Decisions}, nil)
	sec, _ := os.ReadFile(filepath.Join(p.Secure, "data.xml"))
	if !strings.Contains(string(sec), "confidentiel") || !strings.Contains(string(sec), `vault:retained="true"`) {
		t.Fatalf("le schéma réel doit accepter le nœud conservé :\n%s", sec)
	}
	pub, _ := os.ReadFile(pubFile)
	if strings.Contains(string(pub), "confidentiel") {
		t.Fatal("fuite vers public")
	}
	var ws []struct{ Level string }
	adm.json("GET", "/api/v1/admin/watchers", nil, &ws)
	if len(ws) != 2 {
		t.Fatalf("%+v", ws)
	}
	a.Close()

	// redémarrage : dépôt vérifié, même clé, pas de second bootstrap
	key1, _ := os.ReadFile(p.Key)
	b, err := New(ctx, config(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	key2, _ := os.ReadFile(p.Key)
	if !bytes.Equal(key1, key2) {
		t.Fatal("la clé de signature doit être conservée")
	}
	n, _ := b.db.Accounts().CountUsers(ctx)
	if n != 3 {
		t.Fatalf("%d comptes", n)
	}
}

func TestRefusesInsecureSetup(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git indisponible")
	}
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config(t, dir)
	cfg.SeedPath = ""
	if _, err := New(ctx, cfg); err == nil {
		t.Fatal("dépôt absent sans data.xml initial accepté")
	}
	cfg = config(t, dir)
	a, err := New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	os.Chmod(a.paths.Key, 0o644)
	if _, err := New(ctx, cfg); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("clé lisible par tous acceptée : %v", err)
	}
	os.Chmod(a.paths.Key, 0o600)
	bad := config(t, t.TempDir())
	bad.SeedPath = filepath.Join(t.TempDir(), "x.xml")
	os.WriteFile(bad.SeedPath, []byte(`<catalog><item/></catalog>`), 0o600)
	if _, err := New(ctx, bad); err == nil {
		t.Fatal("data.xml initial non conforme accepté")
	}
	if _, err := New(ctx, Config{DataDir: "relatif", SchemaPath: "x"}); err == nil {
		t.Fatal("chemin relatif accepté")
	}
}

func TestWorkDirGroups(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git indisponible")
	}
	groups, _ := os.Getgroups()
	gid := -1
	for _, g := range groups {
		if g != os.Getgid() {
			gid = g
			break
		}
	}
	if gid < 0 {
		t.Skip("aucun groupe secondaire disponible")
	}
	cfg := config(t, t.TempDir())
	cfg.PublicGroup, cfg.SecureGroup = strconv.Itoa(gid), strconv.Itoa(gid)
	a, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	for _, dir := range []string{a.paths.Public, a.paths.Secure} {
		for path, want := range map[string]os.FileMode{dir: 0o770 | os.ModeSetgid | os.ModeDir, filepath.Join(dir, "data.xml"): 0o660} {
			st, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if st.Mode() != want || int(st.Sys().(*syscall.Stat_t).Gid) != gid {
				t.Errorf("%s : %v gid %d", path, st.Mode(), st.Sys().(*syscall.Stat_t).Gid)
			}
		}
	}
	if st, _ := os.Stat(filepath.Dir(a.paths.Public)); st.Mode().Perm() != 0o711 {
		t.Errorf("work/ : %v", st.Mode())
	}
	cfg.PublicGroup = "groupe-qui-nexiste-pas"
	a.Close()
	if _, err := New(context.Background(), cfg); err == nil {
		t.Fatal("groupe inconnu accepté")
	}
}

// TestEndToEndDrawio : format draw.io, sans schéma. Une flèche secure vers
// une boîte publique que public supprime ouvre un conflit ; l'admin conserve.
func TestEndToEndDrawio(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git indisponible")
	}
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config(t, dir)
	cfg.Format, cfg.SchemaPath, cfg.SeedPath = FormatDrawio, "", "../../examples/diagramme.drawio"
	a, err := New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	p := a.paths
	pubFile, secFile := filepath.Join(p.Public, DrawioFile), filepath.Join(p.Secure, DrawioFile)
	for _, path := range []string{pubFile, secFile} {
		b, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(b, []byte(`value="Serveur"`)) || bytes.Contains(b, []byte("vault")) {
			t.Fatalf("%s : %v\n%s", path, err, b)
		}
		if st, _ := os.Stat(path); st.Mode().Perm()&0o007 != 0 {
			t.Fatalf("%s accessible aux autres", path)
		}
	}
	for _, d := range []string{p.Public, p.Secure} {
		if _, err := os.Stat(filepath.Join(d, "data.xml")); err == nil {
			t.Fatal("la forme interne ne doit pas rester dans le dossier")
		}
	}

	ts := httptest.NewTLSServer(a.Handler())
	defer ts.Close()
	adm := login(t, ts, "admin", adminPW)
	adm.json("POST", "/api/v1/admin/users", map[string]string{"username": "ursula", "role": "user", "password": adminPW}, nil)
	adm.json("POST", "/api/v1/admin/users", map[string]string{"username": "sam", "role": "secure_user", "password": adminPW}, nil)
	u, s := login(t, ts, "ursula", adminPW), login(t, ts, "sam", adminPW)
	var pend struct {
		Status, FileHash string
		Reverted         int
	}

	// secure : une note et une flèche note → base (boîte publique)
	sec, _ := os.ReadFile(secFile)
	sec = bytes.Replace(sec, []byte("      </root>"), []byte(`<mxCell id="note" value="confidentiel" style="shape=note;" vertex="1" parent="1"><mxGeometry x="80" y="200" width="120" height="60" as="geometry"/></mxCell>
<mxCell id="vers-base" edge="1" parent="1" source="note" target="base"><mxGeometry relative="1" as="geometry"/></mxCell>
      </root>`), 1)
	os.WriteFile(secFile, sec, 0o660)
	s.json("POST", "/api/v1/secure/pending/rescan", nil, &pend)
	if pend.Status != "pending" || pend.Reverted != 0 {
		t.Fatalf("%+v", pend)
	}
	s.json("POST", "/api/v1/secure/commits", map[string]string{"fileHash": pend.FileHash, "message": "note"}, nil)
	if after, _ := os.ReadFile(secFile); !bytes.Equal(after, sec) {
		t.Fatal("le fichier draw.io ne doit pas être réécrit après un commit")
	}

	// secure : modifier une boîte publique est annulé
	os.WriteFile(secFile, bytes.Replace(sec, []byte(`value="Serveur"`), []byte(`value="Piraté"`), 1), 0o660)
	s.json("POST", "/api/v1/secure/pending/rescan", nil, &pend)
	if b, _ := os.ReadFile(secFile); pend.Status != "clean" || pend.Reverted != 1 || !bytes.Contains(b, []byte(`value="Serveur"`)) || !bytes.Contains(b, []byte("confidentiel")) {
		t.Fatalf("modification publique non annulée : %+v\n%s", pend, b)
	}

	// public : un fichier qui n'est pas un diagramme est rejeté
	good, _ := os.ReadFile(pubFile)
	os.WriteFile(pubFile, []byte(`<catalog/>`), 0o660)
	u.json("POST", "/api/v1/public/pending/rescan", nil, &pend)
	if pend.Status != "rejected" {
		t.Fatalf("%+v", pend)
	}

	// public : suppression de la base (et de sa flèche, comme draw.io)
	cut := func(b []byte, id string) []byte {
		k := bytes.Index(b, []byte(` id="`+id+`"`))
		i := bytes.LastIndex(b[:k], []byte("<mxCell"))
		j := k + bytes.Index(b[k:], []byte("</mxCell>")) + len("</mxCell>")
		return append(b[:i:i], b[j:]...)
	}
	edited := cut(cut(good, "base"), "lien")
	os.WriteFile(pubFile, edited, 0o660)
	u.json("POST", "/api/v1/public/pending/rescan", nil, &pend)
	u.json("POST", "/api/v1/public/commits", map[string]string{"fileHash": pend.FileHash, "message": "supprime la base"}, nil)
	if _, err := a.orch.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	var conflict struct {
		Items []struct{ Kind string }
	}
	var st struct{ Conflict *struct{ ID string } }
	adm.json("GET", "/api/v1/admin/sync", nil, &st)
	if st.Conflict == nil {
		t.Fatal("conflit attendu")
	}
	adm.json("GET", "/api/v1/admin/conflicts/"+st.Conflict.ID, nil, &conflict)
	if len(conflict.Items) != 1 || conflict.Items[0].Kind != "secure_reference_broken" {
		t.Fatalf("%+v", conflict)
	}
	var pv struct{ Decisions []map[string]string }
	adm.json("POST", "/api/v1/admin/conflicts/"+st.Conflict.ID+"/preview", map[string]any{}, &pv)
	adm.json("POST", "/api/v1/admin/conflicts/"+st.Conflict.ID+"/resolve", map[string]any{"decisions": pv.Decisions}, nil)

	sec, _ = os.ReadFile(secFile)
	for _, want := range []string{`id="base"`, `value="Base de données"`, `<mxGeometry as="geometry" height="80"`, `source="note"`, `target="base"`, "confidentiel"} {
		if !bytes.Contains(sec, []byte(want)) {
			t.Fatalf("secure sans %q après conservation :\n%s", want, sec)
		}
	}
	if bytes.Contains(sec, []byte(`id="lien"`)) {
		t.Fatal("la flèche publique supprimée ne doit pas revenir")
	}
	if pub, _ := os.ReadFile(pubFile); !bytes.Equal(pub, edited) || bytes.Contains(pub, []byte("confidentiel")) {
		t.Fatal("public ne doit pas changer")
	}
	// la version secure suivante reste stable
	s.json("POST", "/api/v1/secure/pending/rescan", nil, &pend)
	if pend.Status != "clean" {
		t.Fatalf("%+v", pend)
	}
	a.Close()

	// le format ne change pas après la création du dépôt
	xml := config(t, dir)
	if _, err := New(ctx, xml); err == nil || !strings.Contains(err.Error(), "format") {
		t.Fatalf("changement de format accepté : %v", err)
	}
	b, err := New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
}
