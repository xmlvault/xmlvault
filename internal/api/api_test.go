package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/testenv"
	"github.com/xmlvault/xmlvault/internal/web"
)

type rig struct {
	t   *testing.T
	env *testenv.Env
	srv *Server
	ts  *httptest.Server
}

func newRig(t *testing.T, opts ...func(*Config)) *rig {
	t.Helper()
	e := testenv.New(t)
	cfg := Config{Auth: e.Auth, Public: e.Public, Secure: e.Secure, Admin: e.Admin, Web: web.Handler(), Logf: func(string, ...any) {}, Audit: e.DB.Audit()}
	for _, o := range opts {
		o(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(s)
	t.Cleanup(ts.Close)
	return &rig{t: t, env: e, srv: s, ts: ts}
}

// client est un navigateur minimal : cookies + jeton CSRF.
type client struct {
	r    *rig
	http *http.Client
	csrf string
}

func (r *rig) client() *client {
	jar, _ := cookiejar.New(nil)
	c := *r.ts.Client() // copie : chaque navigateur a ses propres cookies
	c.Jar = jar
	return &client{r: r, http: &c}
}

type resp struct {
	status int
	header http.Header
	body   []byte
}

func (c *client) do(method, path string, body any, hdr ...string) resp {
	c.r.t.Helper()
	var rd io.Reader
	if body != nil {
		switch b := body.(type) {
		case string:
			rd = strings.NewReader(b)
		default:
			j, _ := json.Marshal(b)
			rd = bytes.NewReader(j)
		}
	}
	req, _ := http.NewRequest(method, c.r.ts.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" {
		req.Header.Set(HeaderCSRF, c.csrf)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i+1] == "" {
			req.Header.Del(hdr[i])
		} else {
			req.Header.Set(hdr[i], hdr[i+1])
		}
	}
	res, err := c.http.Do(req)
	if err != nil {
		c.r.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{status: res.StatusCode, header: res.Header, body: b}
}

func (c *client) login(user string) meDTO {
	c.r.t.Helper()
	res := c.do("POST", "/api/v1/auth/login", map[string]string{"username": user, "password": testenv.Password})
	if res.status != 200 {
		c.r.t.Fatalf("login %s: %d %s", user, res.status, res.body)
	}
	var m meDTO
	json.Unmarshal(res.body, &m)
	c.csrf = m.CSRF
	return m
}

func decodeInto(t *testing.T, r resp, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("%v : %s", err, r.body)
	}
}

func TestLoginSetsHardenedCookies(t *testing.T) {
	r := newRig(t)
	c := r.client()
	res := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "ursula", "password": testenv.Password})
	if res.status != 200 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	var m meDTO
	decodeInto(t, res, &m)
	if m.Username != "ursula" || m.Role != "user" || len(m.Areas) != 1 || m.Areas[0] != "public" || m.CSRF == "" {
		t.Fatalf("%+v", m)
	}
	cookies := res.header.Values("Set-Cookie")
	if len(cookies) != 2 {
		t.Fatalf("%v", cookies)
	}
	for _, ck := range cookies {
		for _, want := range []string{"HttpOnly", "Secure", "SameSite=Strict"} {
			if !strings.Contains(ck, want) {
				t.Errorf("%s sans %s", ck, want)
			}
		}
	}
	if !strings.Contains(strings.Join(cookies, " "), "Path=/api/v1/auth/") {
		t.Fatal("le refresh token doit être limité aux routes d'authentification")
	}
	c.csrf = m.CSRF
	if res := c.do("GET", "/api/v1/public/pending", nil); res.status != 200 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if res := c.do("GET", "/api/v1/auth/me", nil); res.status != 200 || !strings.Contains(string(res.body), m.CSRF) {
		t.Fatalf("%d %s", res.status, res.body)
	}
	// login par formulaire (autre site) : refusé
	if res := c.do("POST", "/api/v1/auth/login", "username=a&password=b", "Content-Type", "application/x-www-form-urlencoded"); res.status != 415 {
		t.Fatalf("%d", res.status)
	}
	// mauvais mot de passe
	if res := r.client().do("POST", "/api/v1/auth/login", map[string]string{"username": "ursula", "password": "faux faux faux"}); res.status != 401 {
		t.Fatalf("%d", res.status)
	}
}

func TestCSRFAndOrigin(t *testing.T) {
	r := newRig(t)
	c := r.client()
	c.login("ursula")
	token := c.csrf
	c.csrf = ""
	if res := c.do("POST", "/api/v1/public/pending/rescan", nil); res.status != 403 {
		t.Fatalf("sans CSRF : %d", res.status)
	}
	c.csrf = "faux"
	if res := c.do("POST", "/api/v1/public/pending/rescan", nil); res.status != 403 {
		t.Fatalf("CSRF faux : %d", res.status)
	}
	c.csrf = token
	if res := c.do("POST", "/api/v1/public/pending/rescan", nil); res.status != 200 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if res := c.do("POST", "/api/v1/public/pending/rescan", nil, "Origin", "https://evil.example"); res.status != 403 {
		t.Fatalf("origine étrangère : %d", res.status)
	}
	if res := c.do("POST", "/api/v1/public/pending/rescan", nil, "Sec-Fetch-Site", "cross-site"); res.status != 403 {
		t.Fatalf("cross-site : %d", res.status)
	}
	if res := c.do("POST", "/api/v1/public/pending/rescan", nil, "Origin", r.ts.URL, "Sec-Fetch-Site", "same-origin"); res.status != 200 {
		t.Fatalf("même origine : %d %s", res.status, res.body)
	}
}

// Le cœur de l'anti-fuite : pour un utilisateur public, tout ce qui touche à
// secure ou à l'admin est indiscernable d'une route qui n'existe pas.
func TestOutOfScopeIsIndistinguishableFromNonexistent(t *testing.T) {
	r := newRig(t)
	c := r.client()
	c.login("ursula")
	reference := c.do("GET", "/api/v1/nexistepas", nil)
	if reference.status != 404 {
		t.Fatalf("%d", reference.status)
	}
	probes := []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/v1/secure/pending", nil},
		{"GET", "/api/v1/secure/commits?limit=abc", nil},
		{"GET", "/api/v1/secure/diff?from=x&to=y", nil},
		{"GET", "/api/v1/secure/sync", nil},
		{"POST", "/api/v1/secure/commits", "{pas du json"},
		{"POST", "/api/v1/secure/restore", map[string]any{"version": "v1", "inconnu": 1}},
		{"GET", "/api/v1/admin/conflicts/conflict-0001", nil},
		{"POST", "/api/v1/admin/conflicts/conflict-0001/resolve", map[string]any{}},
		{"GET", "/api/v1/admin/users", nil},
		{"PATCH", "/api/v1/admin/users/1", map[string]any{"role": "admin"}},
		{"GET", "/api/v1/admin/audit?since=pas-une-date", nil},
		{"DELETE", "/api/v1/public/pending", nil},                                                              // méthode inconnue : pas de 405
		{"GET", "/api/v1/public/diff?from=" + strings.Repeat("0", 40) + "&to=" + strings.Repeat("0", 40), nil}, // version inconnue
		{"PUT", "/api/v1/secure", nil},
		{"GET", "/api/v1/secure/file", nil},
		{"PUT", "/api/v1/secure/file", map[string]any{"baseHash": "x", "content": "<a/>"}},
	}
	for _, p := range probes {
		got := c.do(p.method, p.path, p.body)
		if got.status != reference.status || !bytes.Equal(got.body, reference.body) {
			t.Errorf("%s %s : %d %s (attendu %d %s)", p.method, p.path, got.status, got.body, reference.status, reference.body)
		}
		if a, b := headerNames(got.header), headerNames(reference.header); a != b {
			t.Errorf("%s %s : en-têtes %s ≠ %s", p.method, p.path, a, b)
		}
	}
	// un commit qui n'existe que dans secure n'est pas lisible depuis public
	r.env.Edit(domain.OriginSecure, testenv.AddNote(0, "secret"))
	sam := r.client()
	sam.login("sam")
	var sp pendingDTO
	decodeInto(t, sam.do("GET", "/api/v1/secure/pending", nil), &sp)
	var sc commitDTO
	decodeInto(t, sam.do("POST", "/api/v1/secure/commits", map[string]string{"fileHash": sp.FileHash, "message": "note"}), &sc)
	for _, v := range []string{sc.Hash, "inconnue", strings.Repeat("0", 40), "../x"} {
		if got := c.do("GET", "/api/v1/public/file?version="+v, nil); got.status != 404 || !bytes.Equal(got.body, reference.body) {
			t.Errorf("version %s : %d %s", v, got.status, got.body)
		}
	}
	// et le secure_user ne voit rien de public ni de l'admin
	s := r.client()
	s.login("sam")
	for _, path := range []string{"/api/v1/public/pending", "/api/v1/public/file", "/api/v1/admin/sync", "/api/v1/admin/watchers"} {
		if got := s.do("GET", path, nil); got.status != 404 || !bytes.Equal(got.body, reference.body) {
			t.Errorf("sam %s : %d %s", path, got.status, got.body)
		}
	}
}

func headerNames(h http.Header) string {
	var ks []string
	for k := range h {
		if k != "Date" {
			ks = append(ks, k)
		}
	}
	sort.Strings(ks)
	return strings.Join(ks, ",")
}

func TestUnauthenticatedIsUniform(t *testing.T) {
	r := newRig(t)
	c := r.client()
	ref := c.do("GET", "/api/v1/public/pending", nil)
	if ref.status != 401 {
		t.Fatalf("%d", ref.status)
	}
	for _, p := range []string{"/api/v1/secure/pending", "/api/v1/admin/users", "/api/v1/nexistepas", "/api/v1/auth/me"} {
		if got := c.do("GET", p, nil); got.status != 401 || !bytes.Equal(got.body, ref.body) {
			t.Errorf("%s : %d %s", p, got.status, got.body)
		}
	}
	if got := c.do("GET", "/api/v1/openapi.json", nil); got.status != 200 {
		t.Fatalf("la description de l'API est publique : %d", got.status)
	}
}

func TestRefreshRotationAndLogout(t *testing.T) {
	r := newRig(t)
	c := r.client()
	c.login("sam")
	res := c.do("POST", "/api/v1/auth/refresh", map[string]any{})
	if res.status != 200 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	var m meDTO
	decodeInto(t, res, &m)
	c.csrf = m.CSRF
	if res := c.do("GET", "/api/v1/secure/sync", nil); res.status != 200 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if res := c.do("POST", "/api/v1/auth/logout", nil); res.status != 204 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if res := c.do("GET", "/api/v1/secure/sync", nil); res.status != 401 {
		t.Fatalf("après déconnexion : %d", res.status)
	}
	if res := c.do("POST", "/api/v1/auth/refresh", map[string]any{}); res.status != 401 {
		t.Fatalf("refresh après déconnexion : %d", res.status)
	}
}

func TestCommitFlowAndAdminArbitrationOverHTTP(t *testing.T) {
	r := newRig(t)
	sam, u, adm := r.client(), r.client(), r.client()
	sam.login("sam")
	u.login("ursula")
	adm.login("admin")

	r.env.Edit(domain.OriginSecure, testenv.AddNote(0, "sous A"))
	var p pendingDTO
	decodeInto(t, sam.do("GET", "/api/v1/secure/pending", nil), &p)
	if res := sam.do("POST", "/api/v1/secure/commits", map[string]string{"fileHash": p.FileHash, "message": "note"}); res.status != 201 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	// commit sur un fichier qui a changé depuis l'affichage : 409
	r.env.Edit(domain.OriginPublic, func(d *domain.Document) { d.Root.Children = d.Root.Children[1:] })
	if res := u.do("POST", "/api/v1/public/commits", map[string]string{"fileHash": "obsolète", "message": "x"}); res.status != 409 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	decodeInto(t, u.do("GET", "/api/v1/public/pending", nil), &p)
	res := u.do("POST", "/api/v1/public/commits", map[string]string{"fileHash": p.FileHash, "message": "supprime A"})
	if res.status != 201 || strings.Contains(string(res.body), "secure") {
		t.Fatalf("la suppression est acceptée sans rien révéler : %d %s", res.status, res.body)
	}
	if _, err := r.env.Orch.SyncOnce(r.env.Ctx); err != nil {
		t.Fatal(err)
	}
	var st adminSyncDTO
	decodeInto(t, adm.do("GET", "/api/v1/admin/sync", nil), &st)
	if st.State != "conflict" || st.Conflict == nil {
		t.Fatalf("%+v", st)
	}
	id := st.Conflict.ID
	var pv previewDTO
	decodeInto(t, adm.do("POST", "/api/v1/admin/conflicts/"+id+"/preview", map[string]any{}), &pv)
	if !strings.Contains(pv.After, `vault:retained="true"`) || len(pv.Decisions) != 1 || pv.AfterFile != "" {
		t.Fatalf("%+v", pv)
	}
	bad := adm.do("POST", "/api/v1/admin/conflicts/"+id+"/resolve", map[string]any{"decisions": []decisionDTO{{NodeID: "inconnu", Kind: "keep"}}})
	if bad.status != 400 {
		t.Fatalf("%d %s", bad.status, bad.body)
	}
	res = adm.do("POST", "/api/v1/admin/conflicts/"+id+"/resolve", map[string]any{"decisions": pv.Decisions, "message": "arbitrage"})
	var out resultDTO
	decodeInto(t, res, &out)
	if res.status != 200 || out.Outcome != "merged" {
		t.Fatalf("%d %s", res.status, res.body)
	}
	var log []commitDTO
	decodeInto(t, sam.do("GET", "/api/v1/secure/commits?limit=1", nil), &log)
	if log[0].Hash != out.MergeCommit || log[0].Author.Name != "admin" || log[0].Message != "arbitrage" {
		t.Fatalf("%+v", log[0])
	}
	var evs []auditDTO
	decodeInto(t, adm.do("GET", "/api/v1/admin/audit?action=sync_conflict_arbitrated", nil), &evs)
	if len(evs) != 1 || evs[0].Actor != "admin" {
		t.Fatalf("%+v", evs)
	}
}

func TestAdminUserManagementOverHTTP(t *testing.T) {
	r := newRig(t)
	adm := r.client()
	adm.login("admin")
	res := adm.do("POST", "/api/v1/admin/users", map[string]string{"username": "nina", "role": "secure_user", "password": testenv.Password})
	var u userDTO
	decodeInto(t, res, &u)
	if res.status != 201 || u.Role != "secure_user" || strings.Contains(string(res.body), "argon2") {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if res := adm.do("POST", "/api/v1/admin/users", map[string]string{"username": "nina", "role": "user", "password": testenv.Password}); res.status != 409 {
		t.Fatalf("%d", res.status)
	}
	if res := adm.do("POST", "/api/v1/admin/users", map[string]string{"username": "x", "role": "user", "password": "court"}); res.status != 400 {
		t.Fatalf("%d", res.status)
	}
	if res := adm.do("PATCH", "/api/v1/admin/users/999", map[string]bool{"unlock": true}); res.status != 404 {
		t.Fatalf("%d", res.status)
	}
	if res := adm.do("PATCH", "/api/v1/admin/users/1", map[string]string{"role": "user"}); res.status != 409 {
		t.Fatalf("dernier admin : %d %s", res.status, res.body)
	}
	var ws []watcherDTO
	if res := adm.do("GET", "/api/v1/admin/watchers", nil); res.status != 200 {
		t.Fatalf("%d", res.status)
	} else {
		decodeInto(t, res, &ws)
	}
}

func TestSecurityHeadersAndWeb(t *testing.T) {
	r := newRig(t)
	c := r.client()
	for _, path := range []string{"/", "/app.js", "/api/v1/openapi.json", "/api/v1/nexistepas", "/inconnu"} {
		res := c.do("GET", path, nil)
		h := res.header
		if !strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self'") || !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
			h.Get("Strict-Transport-Security") == "" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s : en-têtes %v", path, h)
		}
	}
	if res := c.do("GET", "/", nil); res.status != 200 || !strings.Contains(string(res.body), "XMLVault") {
		t.Fatalf("%d", res.status)
	}
	if res := c.do("GET", "/inconnu", nil); res.status != 404 {
		t.Fatalf("%d", res.status)
	}
	if res := c.do("POST", "/", "x"); res.status != 404 {
		t.Fatalf("%d", res.status)
	}
	if res := c.do("GET", "/api/v1/public/pending", nil); res.header.Get("Cache-Control") != "no-store" {
		t.Fatal("les réponses API ne doivent pas être mises en cache")
	}
}

func TestBodyLimitsAndStrictJSON(t *testing.T) {
	r := newRig(t)
	c := r.client()
	c.login("ursula")
	big := `{"version":"` + strings.Repeat("a", defaultBody) + `"}`
	if res := c.do("POST", "/api/v1/public/restore", big); res.status != 413 {
		t.Fatalf("%d", res.status)
	}
	if res := c.do("POST", "/api/v1/public/restore", map[string]any{"version": "v", "admin": true}); res.status != 400 {
		t.Fatalf("champ inconnu : %d", res.status)
	}
	if res := c.do("POST", "/api/v1/public/restore", `{"version":"v"}{"x":1}`); res.status != 400 {
		t.Fatalf("données en trop : %d", res.status)
	}
}

// openapi.json décrit exactement les routes servies.
func TestOpenAPIMatchesRoutes(t *testing.T) {
	r := newRig(t)
	var spec struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	b, err := os.ReadFile("openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	inSpec := map[string]bool{}
	for p, ops := range spec.Paths {
		for m := range ops {
			inSpec[strings.ToUpper(m)+" "+p] = true
		}
	}
	served := map[string]bool{}
	for _, rt := range r.srv.table {
		served[rt.method+" "+rt.path] = true
		if !inSpec[rt.method+" "+rt.path] {
			t.Errorf("route non documentée : %s %s", rt.method, rt.path)
		}
	}
	for k := range inSpec {
		if !served[k] {
			t.Errorf("route documentée mais absente : %s", k)
		}
	}
}

// L'interface ne doit jamais interpréter de donnée comme du HTML.
func TestWebHasNoHTMLSinks(t *testing.T) {
	b, err := os.ReadFile("../web/static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, sink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"} {
		if bytes.Contains(b, []byte(sink)) {
			t.Errorf("app.js utilise %s", sink)
		}
	}
	html, _ := os.ReadFile("../web/static/index.html")
	if bytes.Contains(html, []byte("<script>")) || bytes.Contains(html, []byte("style=")) || bytes.Contains(html, []byte("onclick")) {
		t.Error("index.html contient du code ou du style en ligne (interdit par la CSP)")
	}
}

func TestEditorFileFlowOverHTTP(t *testing.T) {
	r := newRig(t)
	u := r.client()
	if m := u.login("ursula"); m.DrawioURL != "" {
		t.Fatalf("pas d'éditeur configuré : %q", m.DrawioURL)
	}
	var f fileDTO
	decodeInto(t, u.do("GET", "/api/v1/public/file", nil), &f)
	if f.Name != "data.xml" || f.Hash == "" || !strings.Contains(f.Content, "<") {
		t.Fatalf("%+v", f)
	}
	edited := strings.Replace(f.Content, "</catalog>", "<item><name>ajout web</name></item></catalog>", 1)
	if edited == f.Content {
		t.Fatalf("contenu inattendu : %s", f.Content)
	}
	res := u.do("PUT", "/api/v1/public/file", map[string]string{"baseHash": f.Hash, "content": edited})
	var saved savedDTO
	decodeInto(t, res, &saved)
	if res.status != 200 || saved.Pending.Status != "pending" || saved.Pending.FileHash != saved.File.Hash {
		t.Fatalf("%d %s", res.status, res.body)
	}
	// second enregistrement sur l'ancienne base : 409, rien n'est écrasé
	if res := u.do("PUT", "/api/v1/public/file", map[string]string{"baseHash": f.Hash, "content": f.Content}); res.status != 409 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if res := u.do("PUT", "/api/v1/public/file", map[string]string{"baseHash": saved.File.Hash, "content": "<catalog>"}); res.status != 422 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	// puis la validation habituelle
	res = u.do("POST", "/api/v1/public/commits", map[string]string{"fileHash": saved.Pending.FileHash, "message": "depuis l'éditeur"})
	var c commitDTO
	decodeInto(t, res, &c)
	if res.status != 201 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	// consultation des versions committées
	var at fileDTO
	decodeInto(t, u.do("GET", "/api/v1/public/file?version="+c.Hash, nil), &at)
	if !strings.Contains(at.Content, "ajout web") || at.Name != "data.xml" {
		t.Fatalf("%+v", at)
	}
	var log []commitDTO
	decodeInto(t, u.do("GET", "/api/v1/public/commits", nil), &log)
	decodeInto(t, u.do("GET", "/api/v1/public/file?version="+log[len(log)-1].Hash, nil), &at)
	if strings.Contains(at.Content, "ajout web") {
		t.Fatalf("version initiale : %s", at.Content)
	}
	adm := r.client()
	adm.login("admin")
	var evs []auditDTO
	decodeInto(t, adm.do("GET", "/api/v1/admin/audit?action=file_saved", nil), &evs)
	if len(evs) != 1 || evs[0].Actor != "ursula" || evs[0].Level != "public" || strings.Contains(evs[0].Detail, "ajout") {
		t.Fatalf("%+v", evs)
	}
}

func TestDrawioURLInCSPAndMe(t *testing.T) {
	r := newRig(t, func(c *Config) { c.DrawioURL = "https://vault.exemple.org:8444/" })
	c := r.client()
	if m := c.login("ursula"); m.DrawioURL != "https://vault.exemple.org:8444" {
		t.Fatalf("%q", m.DrawioURL)
	}
	csp := c.do("GET", "/", nil).header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-src https://vault.exemple.org:8444;") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatal(csp)
	}
	plain := newRig(t).client().do("GET", "/", nil).header.Get("Content-Security-Policy")
	if strings.Contains(plain, "frame-src") {
		t.Fatal(plain)
	}
}

func TestEditorOriginValidation(t *testing.T) {
	for in, want := range map[string]string{
		"https://h:8444":         "https://h:8444",
		"https://h.exemple.org/": "https://h.exemple.org",
		"http://localhost:8080":  "http://localhost:8080",
	} {
		if got, err := EditorOrigin(in); err != nil || got != want {
			t.Errorf("%s : %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "h:8444", "http://h:8080", "https://u:p@h", "https://h/drawio", "https://h?x=1", "javascript:alert(1)", "https://h;script-src *", "ftp://h"} {
		if _, err := EditorOrigin(bad); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}
