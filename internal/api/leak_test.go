package api

// Tests anti-fuite : un utilisateur du niveau public ne doit
// pouvoir déduire ni le contenu de secure, ni l'existence de contenu secure,
// par aucune réponse, aucune différence de taille ni de durée.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/orchestrator"
	"github.com/xmlvault/xmlvault/internal/testenv"
)

const marker = "SECRET-7f3a9c"

// secureActivity : sam écrit le marqueur partout où il le peut (texte,
// attribut, message de commit, étiquette), public supprime ensuite l'item qui
// porte ce contenu, l'admin conserve le nœud, sam restaure une version.
func secureActivity(t *testing.T, r *rig) (sam, u, adm *client) {
	t.Helper()
	sam, u, adm = r.client(), r.client(), r.client()
	sam.login("sam")
	u.login("ursula")
	adm.login("admin")
	r.env.Edit(domain.OriginSecure, func(d *domain.Document) {
		d.Root.Children[0].Children = append(d.Root.Children[0].Children,
			&domain.Node{Name: "note", Text: marker, Attrs: []domain.Attr{{Name: "ref", Value: marker}}})
	})
	var p pendingDTO
	decodeInto(t, sam.do("GET", "/api/v1/secure/pending", nil), &p)
	var c commitDTO
	decodeInto(t, sam.do("POST", "/api/v1/secure/commits", map[string]string{"fileHash": p.FileHash, "message": "commit " + marker}), &c)
	if res := sam.do("POST", "/api/v1/secure/tags", map[string]string{"name": "v-" + strings.ToLower(marker), "version": c.Hash, "message": marker}); res.status != 201 {
		t.Fatalf("%d %s", res.status, res.body)
	}

	r.env.Edit(domain.OriginPublic, func(d *domain.Document) { d.Root.Children = d.Root.Children[1:] })
	decodeInto(t, u.do("GET", "/api/v1/public/pending", nil), &p)
	if res := u.do("POST", "/api/v1/public/commits", map[string]string{"fileHash": p.FileHash, "message": "supprime A"}); res.status != 201 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	res, err := r.env.Orch.SyncOnce(r.env.Ctx)
	if err != nil || res.Outcome != orchestrator.OutcomeConflict {
		t.Fatalf("%v %+v", err, res)
	}
	var pv previewDTO
	decodeInto(t, adm.do("POST", "/api/v1/admin/conflicts/"+res.Conflict.ID+"/preview", map[string]any{}), &pv)
	if res := adm.do("POST", "/api/v1/admin/conflicts/"+res.Conflict.ID+"/resolve", map[string]any{"decisions": pv.Decisions, "message": "arbitrage " + marker}); res.status != 200 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if res := sam.do("POST", "/api/v1/secure/restore", map[string]any{"version": c.Parents[0], "message": "restauration " + marker}); res.status != 201 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	return sam, u, adm
}

func TestSecureContentNeverReachesPublic(t *testing.T) {
	r := newRig(t)
	_, u, _ := secureActivity(t, r)

	// des modifications publiques après coup, pour avoir plusieurs versions
	r.env.Edit(domain.OriginPublic, func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "y2" })
	var p pendingDTO
	decodeInto(t, u.do("GET", "/api/v1/public/pending", nil), &p)
	var c commitDTO
	decodeInto(t, u.do("POST", "/api/v1/public/commits", map[string]string{"fileHash": p.FileHash, "message": "y2"}), &c)
	u.do("POST", "/api/v1/public/tags", map[string]string{"name": "v2", "version": c.Hash})
	if _, err := r.env.Orch.SyncOnce(r.env.Ctx); err != nil {
		t.Fatal(err)
	}

	var bodies [][]byte
	get := func(method, path string, body any) resp {
		res := u.do(method, path, body)
		bodies = append(bodies, res.body)
		return res
	}
	get("GET", "/api/v1/auth/me", nil)
	get("GET", "/api/v1/public/pending", nil)
	get("POST", "/api/v1/public/pending/rescan", nil)
	get("GET", "/api/v1/public/tags", nil)
	var log []commitDTO
	decodeInto(t, get("GET", "/api/v1/public/commits?limit=500", nil), &log)
	for i := range log {
		for j := range log {
			if i != j {
				get("GET", "/api/v1/public/diff?from="+log[i].Hash+"&to="+log[j].Hash, nil)
			}
		}
	}
	for _, b := range bodies {
		for _, bad := range []string{marker, `"origin":"secure"`, `"retained"`, "conflict", "merge"} {
			if bytes.Contains(b, []byte(bad)) {
				t.Fatalf("%q visible pour un utilisateur public : %s", bad, b)
			}
		}
	}
	for _, c := range log {
		if len(c.Parents) > 1 {
			t.Fatal("aucun commit de fusion ne doit apparaître dans l'historique public")
		}
	}

	// rien dans la branche public : contenus, messages, étiquettes
	git := func(args ...string) string {
		out, err := exec.Command("git", append([]string{"--git-dir=" + r.env.Dirs.RepoDir}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v : %v %s", args, err, out)
		}
		return string(out)
	}
	hist := git("log", "-p", "--format=%H %an %s%n%b", "refs/heads/public")
	for _, h := range strings.Fields(git("rev-list", "refs/heads/public")) {
		hist += git("show", h+":data.xml")
	}
	hist += git("for-each-ref", "--format=%(refname) %(contents)", "refs/tags/public/")
	if strings.Contains(hist, marker) || strings.Contains(hist, `vault:origin="secure"`) || strings.Contains(hist, "retained") {
		t.Fatal("contenu secure dans la branche public")
	}
	// ni dans le dossier public
	if b, _ := exec.Command("cat", r.env.Dirs.PublicDir+"/data.xml").Output(); bytes.Contains(b, []byte(marker)) || bytes.Contains(b, []byte(`"secure"`)) {
		t.Fatal("contenu secure dans le dossier public")
	}
}

// shape remplace les valeurs variables (hash, uuid, dates) par des jetons de
// même longueur : deux réponses de même forme deviennent identiques.
var (
	hashRe = regexp.MustCompile(`[0-9a-f]{40}`)
	uuidRe = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	timeRe = regexp.MustCompile(`"\d{4}-\d\d-\d\dT[0-9:.]+Z"`)
	sha2Re = regexp.MustCompile(`[0-9a-f]{64}`)
	csrfRe = regexp.MustCompile(`"csrf":"[A-Za-z0-9_-]+"`) // propre à chaque session
)

func shape(b []byte) string {
	s := sha2Re.ReplaceAllString(string(b), strings.Repeat("s", 64))
	s = hashRe.ReplaceAllString(s, strings.Repeat("h", 40))
	s = uuidRe.ReplaceAllString(s, "uuid")
	s = csrfRe.ReplaceAllString(s, `"csrf":"…"`)
	return timeRe.ReplaceAllString(s, `"t"`)
}

// Supprimer côté public un nœud qui porte (ou non) du contenu secure donne
// exactement les mêmes réponses publiques, avant comme après la synchronisation.
func TestPublicResponsesDoNotDependOnSecureContent(t *testing.T) {
	scenario := func(withSecure bool) []string {
		r := newRig(t)
		u := r.client()
		u.login("ursula")
		if withSecure {
			sam := r.client()
			sam.login("sam")
			r.env.Edit(domain.OriginSecure, testenv.AddNote(0, "contenu secure"))
			var p pendingDTO
			decodeInto(t, sam.do("GET", "/api/v1/secure/pending", nil), &p)
			sam.do("POST", "/api/v1/secure/commits", map[string]string{"fileHash": p.FileHash, "message": "note"})
		}
		var out []string
		rec := func(res resp) resp { out = append(out, fmt.Sprintf("%d %s", res.status, shape(res.body))); return res }
		r.env.Edit(domain.OriginPublic, func(d *domain.Document) { d.Root.Children = d.Root.Children[1:] })
		var p pendingDTO
		decodeInto(t, rec(u.do("GET", "/api/v1/public/pending", nil)), &p)
		rec(u.do("POST", "/api/v1/public/commits", map[string]string{"fileHash": p.FileHash, "message": "supprime A"}))
		res, err := r.env.Orch.SyncOnce(r.env.Ctx)
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]orchestrator.Outcome{true: orchestrator.OutcomeConflict, false: orchestrator.OutcomeMerged}[withSecure]; res.Outcome != want {
			t.Fatalf("scénario mal construit : %+v", res)
		}
		rec(u.do("GET", "/api/v1/public/pending", nil))
		rec(u.do("GET", "/api/v1/public/commits", nil))
		rec(u.do("GET", "/api/v1/auth/me", nil))
		rec(u.do("GET", "/api/v1/secure/sync", nil))
		rec(u.do("GET", "/api/v1/admin/sync", nil))
		return out
	}
	a, b := scenario(true), scenario(false)
	for i := range a {
		if a[i] != b[i] {
			t.Errorf("réponse %d différente selon le contenu secure :\n  avec : %s\n  sans : %s", i, a[i], b[i])
		}
	}
}

func median(ds []time.Duration) time.Duration {
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2]
}

// La durée d'un refus hors périmètre est celle d'une route inexistante.
func TestTimingOutOfScopeVsNonexistent(t *testing.T) {
	if testing.Short() {
		t.Skip("mesure de durée")
	}
	r := newRig(t, func(c *Config) { c.RateBurst = 1 << 20 })
	u := r.client()
	u.login("ursula")
	probes := map[string]string{
		"hors périmètre": "/api/v1/secure/pending",
		"admin":          "/api/v1/admin/users",
		"inexistante":    "/api/v1/nexistepas",
	}
	samples := map[string][]time.Duration{}
	for i := 0; i < 20; i++ { // échauffement
		for _, p := range probes {
			u.do("GET", p, nil)
		}
	}
	for i := 0; i < 300; i++ {
		for name, p := range probes { // ordre aléatoire à chaque tour (map)
			t0 := time.Now()
			u.do("GET", p, nil)
			samples[name] = append(samples[name], time.Since(t0))
		}
	}
	ref := median(samples["inexistante"])
	for name, s := range samples {
		m := median(s)
		diff := m - ref
		if diff < 0 {
			diff = -diff
		}
		t.Logf("%s : médiane %v", name, m)
		if diff > 300*time.Microsecond+ref/5 {
			t.Errorf("%s : médiane %v contre %v pour une route inexistante", name, m, ref)
		}
	}
}

func TestAuditTrailOfUserActions(t *testing.T) {
	r := newRig(t)
	u := r.client()
	u.login("ursula")
	r.env.Edit(domain.OriginPublic, func(d *domain.Document) { d.Root.Children[0].Children[0].Text = "x2" })
	var p pendingDTO
	decodeInto(t, u.do("GET", "/api/v1/public/pending", nil), &p)
	var c commitDTO
	decodeInto(t, u.do("POST", "/api/v1/public/commits", map[string]string{"fileHash": p.FileHash, "message": "message confidentiel"}), &c)
	u.do("POST", "/api/v1/public/tags", map[string]string{"name": "v1", "version": c.Hash})
	u.do("POST", "/api/v1/public/restore", map[string]any{"version": c.Parents[0]})
	u.do("GET", "/api/v1/secure/pending", nil)
	u.do("GET", "/api/v1/nexistepas", nil)

	evs, err := r.env.DB.Audit().List(r.env.Ctx, audit.Query{Actor: "ursula"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]audit.Event{}
	for _, e := range evs { // du plus récent au plus ancien : on garde le plus récent
		if _, seen := got[e.Action]; !seen {
			got[e.Action] = e
		}
		if strings.Contains(e.Detail, "confidentiel") || strings.Contains(e.Detail, "x2") {
			t.Fatalf("contenu dans l'audit : %+v", e)
		}
	}
	for _, a := range []string{audit.ActionCommit, audit.ActionTagCreated, audit.ActionVersionRestored, audit.ActionAccessDenied, "login"} {
		e, ok := got[a]
		if !ok {
			t.Errorf("action %s non auditée (%v)", a, evs)
			continue
		}
		if e.IP != "127.0.0.1" || e.Time.IsZero() {
			t.Errorf("%s : qui/quand/IP incomplets : %+v", a, e)
		}
	}
	if e := got[audit.ActionCommit]; e.Level != "public" || !strings.Contains(e.Detail, c.Hash[:8]) {
		t.Errorf("%+v", e)
	}
	n := 0
	for _, e := range evs {
		if e.Action == audit.ActionAccessDenied {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("hors périmètre et route inexistante doivent être audités de la même façon : %d", n)
	}
}

func TestGlobalRateLimit(t *testing.T) {
	r := newRig(t, func(c *Config) { c.RateBurst, c.RateInterval = 5, time.Hour })
	u := r.client()
	u.login("ursula") // 1
	codes := []int{}
	for i := 0; i < 6; i++ {
		codes = append(codes, u.do("GET", "/api/v1/public/pending", nil).status)
	}
	if fmt.Sprint(codes) != "[200 200 200 200 429 429]" {
		t.Fatalf("%v", codes)
	}
	var e errorBody
	json.Unmarshal(u.do("GET", "/api/v1/public/pending", nil).body, &e)
	if e.Error != "rate_limited" {
		t.Fatalf("%+v", e)
	}
}
