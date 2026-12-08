package auth_test

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/auth"
	"github.com/xmlvault/xmlvault/internal/rbac"
	"github.com/xmlvault/xmlvault/internal/store"
)

var ctx = context.Background()

const pw = "correct horse battery"

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

type env struct {
	t     *testing.T
	svc   *auth.Service
	db    *store.DB
	clk   *clock
	log   *audit.Memory
	admin auth.User
}

func newEnv(t *testing.T, tweak func(*auth.Config)) *env {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	e := &env{t: t, db: db, clk: &clock{now: time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC)}, log: &audit.Memory{}}
	cfg := auth.Config{Store: db.Accounts(), SigningKey: []byte(strings.Repeat("k", 32)), Audit: e.log, Clock: e.clk.Now,
		Argon2: auth.Argon2Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}}
	if tweak != nil {
		tweak(&cfg)
	}
	if e.svc, err = auth.New(cfg); err != nil {
		t.Fatal(err)
	}
	if e.admin, err = e.svc.Bootstrap(ctx, "root", pw); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) user(name string, role rbac.Role) auth.User {
	e.t.Helper()
	u, err := e.svc.CreateUser(ctx, auth.NewUser{Username: name, Role: role, Password: pw}, "root", "")
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func (e *env) login(name string) (auth.Tokens, rbac.Principal) {
	e.t.Helper()
	tok, p, err := e.svc.Login(ctx, name, pw, "192.0.2.1")
	if err != nil {
		e.t.Fatalf("login %s: %v", name, err)
	}
	return tok, p
}

func (e *env) count(action string) int {
	n := 0
	for _, ev := range e.log.Events() {
		if ev.Action == action {
			n++
		}
	}
	return n
}

func TestLoginAndAuthenticate(t *testing.T) {
	e := newEnv(t, nil)
	e.user("bob", rbac.RoleSecureUser)
	tok, p := e.login("  BOB ")
	if p.Username != "bob" || p.Role != rbac.RoleSecureUser || p.SessionID == "" {
		t.Fatalf("%+v", p)
	}
	if tok.Access == "" || tok.Refresh == "" || tok.CSRF == "" || !tok.AccessExpires.Equal(e.clk.Now().Add(15*time.Minute)) {
		t.Fatalf("%+v", tok)
	}
	got, err := e.svc.Authenticate(ctx, tok.Access)
	if err != nil || got != p {
		t.Fatalf("%v %+v", err, got)
	}
	if !e.svc.CheckCSRF(p, tok.CSRF) || e.svc.CheckCSRF(p, tok.CSRF+"x") || e.svc.CheckCSRF(p, "") {
		t.Fatal("CSRF")
	}
	other := p
	other.SessionID = "autre"
	if e.svc.CheckCSRF(other, tok.CSRF) {
		t.Fatal("le jeton CSRF doit être lié à la session")
	}
	// le jeton d'accès expire au bout de 15 min
	e.clk.Add(15 * time.Minute)
	if _, err := e.svc.Authenticate(ctx, tok.Access); !errors.Is(err, auth.ErrInvalidSession) {
		t.Fatal(err)
	}
	if e.count(auth.ActionLogin) != 1 {
		t.Fatal("connexion non auditée")
	}
}

func TestLoginFailuresAreIndistinguishable(t *testing.T) {
	e := newEnv(t, nil)
	e.user("bob", rbac.RoleUser)
	dis := e.user("carl", rbac.RoleUser)
	yes := true
	if _, err := e.svc.UpdateUser(ctx, dis.ID, auth.UserUpdate{Disabled: &yes}, "root", ""); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ user, pass string }{
		{"bob", "mauvais mot de passe"}, {"inconnu", pw}, {"carl", pw}, {"<script>", pw}, {"bob", strings.Repeat("x", 300)},
	} {
		_, _, err := e.svc.Login(ctx, c.user, c.pass, "192.0.2.1")
		if !errors.Is(err, auth.ErrInvalidCredentials) || err.Error() != auth.ErrInvalidCredentials.Error() {
			t.Fatalf("%s: %v", c.user, err)
		}
	}
	for _, ev := range e.log.Events() {
		if strings.Contains(ev.Actor, "<") || strings.Contains(ev.Detail, pw) {
			t.Fatalf("audit non assaini : %+v", ev)
		}
	}
}

func TestProgressiveLockout(t *testing.T) {
	e := newEnv(t, func(c *auth.Config) { c.IPBurst = 1000 })
	e.user("bob", rbac.RoleUser)
	fail := func() {
		t.Helper()
		if _, _, err := e.svc.Login(ctx, "bob", "mauvais mot de passe", "192.0.2.1"); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatal(err)
		}
	}
	for i := 0; i < 5; i++ {
		fail()
	}
	// verrouillé 1 min : même le bon mot de passe échoue, sans le dire
	if _, _, err := e.svc.Login(ctx, "bob", pw, "192.0.2.1"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatal(err)
	}
	if e.count(auth.ActionAccountLocked) != 1 {
		t.Fatal("verrouillage non audité")
	}
	e.clk.Add(61 * time.Second)
	fail() // 6e échec : 2 min
	e.clk.Add(61 * time.Second)
	if _, _, err := e.svc.Login(ctx, "bob", pw, "192.0.2.1"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatal("le verrouillage doit doubler")
	}
	e.clk.Add(60 * time.Second)
	e.login("bob") // déverrouillé, compteur remis à zéro
	fail()
	e.login("bob")
}

func TestIPRateLimit(t *testing.T) {
	e := newEnv(t, func(c *auth.Config) { c.IPBurst, c.IPInterval = 3, time.Minute })
	for i := 0; i < 3; i++ {
		e.svc.Login(ctx, "x", "y", "198.51.100.7")
	}
	if _, _, err := e.svc.Login(ctx, "root", pw, "198.51.100.7"); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Login(ctx, "root", pw, "198.51.100.8"); err != nil {
		t.Fatal("une autre adresse n'est pas limitée")
	}
	e.clk.Add(time.Minute)
	if _, _, err := e.svc.Login(ctx, "root", pw, "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
}

func TestForgedAccessTokens(t *testing.T) {
	e := newEnv(t, nil)
	tok, _ := e.login("root")
	parts := strings.Split(tok.Access, ".")
	enc := base64.RawURLEncoding.EncodeToString
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	elevated := strings.Replace(string(payload), `"sub":"1"`, `"sub":"2"`, 1)
	other, err := auth.New(auth.Config{Store: e.db.Accounts(), SigningKey: []byte(strings.Repeat("z", 32)), Clock: e.clk.Now,
		Argon2: auth.Argon2Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}})
	if err != nil {
		t.Fatal(err)
	}
	otherTok, _, _ := other.Login(ctx, "root", pw, "192.0.2.9")
	for name, forged := range map[string]string{
		"vide":             "",
		"alg none":         enc([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + parts[1] + ".",
		"alg HS512":        enc([]byte(`{"alg":"HS512","typ":"JWT"}`)) + "." + parts[1] + "." + parts[2],
		"charge modifiée":  parts[0] + "." + enc([]byte(elevated)) + "." + parts[2],
		"signature coupée": parts[0] + "." + parts[1] + "." + parts[2][:10],
		"autre clé":        otherTok.Access,
		"refresh":          tok.Refresh,
		"trop long":        strings.Repeat("a", 5000),
	} {
		if _, err := e.svc.Authenticate(ctx, forged); !errors.Is(err, auth.ErrInvalidSession) {
			t.Errorf("%s accepté: %v", name, err)
		}
	}
}

func TestRefreshRotationAndReuse(t *testing.T) {
	e := newEnv(t, nil)
	tok1, p := e.login("root")
	e.clk.Add(10 * time.Minute)
	tok2, p2, err := e.svc.Refresh(ctx, tok1.Refresh, "192.0.2.1")
	if err != nil || p2.SessionID != p.SessionID || tok2.Refresh == tok1.Refresh || tok2.Access == tok1.Access {
		t.Fatalf("%v %+v", err, p2)
	}
	if _, err := e.svc.Authenticate(ctx, tok2.Access); err != nil {
		t.Fatal(err)
	}
	// rejeu de l'ancien refresh token : la session entière est révoquée
	if _, _, err := e.svc.Refresh(ctx, tok1.Refresh, "203.0.113.5"); !errors.Is(err, auth.ErrInvalidSession) {
		t.Fatal(err)
	}
	if e.count(auth.ActionRefreshReuse) != 1 {
		t.Fatal("rejeu non audité")
	}
	if _, err := e.svc.Authenticate(ctx, tok2.Access); !errors.Is(err, auth.ErrInvalidSession) {
		t.Fatal("le jeton d'accès de la session révoquée doit être refusé")
	}
	if _, _, err := e.svc.Refresh(ctx, tok2.Refresh, "192.0.2.1"); !errors.Is(err, auth.ErrInvalidSession) {
		t.Fatal("le refresh token courant doit aussi être révoqué")
	}
	if _, _, err := e.svc.Refresh(ctx, "inconnu", "192.0.2.1"); !errors.Is(err, auth.ErrInvalidSession) {
		t.Fatal(err)
	}
}

func TestSessionExpiry(t *testing.T) {
	e := newEnv(t, func(c *auth.Config) { c.RefreshIdle, c.SessionMaxAge, c.IPBurst = time.Hour, 3*time.Hour, 1000 })
	tok, _ := e.login("root")
	e.clk.Add(61 * time.Minute)
	if _, _, err := e.svc.Refresh(ctx, tok.Refresh, "x"); !errors.Is(err, auth.ErrInvalidSession) {
		t.Fatal("inactivité : refus attendu")
	}
	tok, _ = e.login("root")
	for i := 0; i < 5; i++ { // rafraîchie régulièrement, mais durée absolue de 3 h
		e.clk.Add(50 * time.Minute)
		var err error
		tok, _, err = e.svc.Refresh(ctx, tok.Refresh, "x")
		if i < 3 && err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		if i == 3 {
			if !errors.Is(err, auth.ErrInvalidSession) {
				t.Fatalf("durée absolue dépassée : %v", err)
			}
			return
		}
	}
}

func TestPrivilegeChangesTakeEffectImmediately(t *testing.T) {
	e := newEnv(t, nil)
	bob := e.user("bob", rbac.RoleSecureUser)
	updates := map[string]auth.UserUpdate{
		"rôle":         {Role: ptr(rbac.RoleUser)},
		"désactivé":    {Disabled: ptr(true)},
		"mot de passe": {Password: ptr("un autre mot de passe")},
	}
	for name, up := range updates {
		t.Run(name, func(t *testing.T) {
			if _, err := e.svc.UpdateUser(ctx, bob.ID, auth.UserUpdate{Role: ptr(rbac.RoleSecureUser), Disabled: ptr(false), Password: ptr(pw)}, "root", ""); err != nil {
				t.Fatal(err)
			}
			tok, _ := e.login("bob")
			if _, err := e.svc.UpdateUser(ctx, bob.ID, up, "root", ""); err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.Authenticate(ctx, tok.Access); !errors.Is(err, auth.ErrInvalidSession) {
				t.Fatal("ancien jeton d'accès accepté")
			}
			if _, _, err := e.svc.Refresh(ctx, tok.Refresh, "x"); !errors.Is(err, auth.ErrInvalidSession) {
				t.Fatal("ancien refresh token accepté")
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

func TestLastAdminIsProtected(t *testing.T) {
	e := newEnv(t, nil)
	for _, up := range []auth.UserUpdate{{Role: ptr(rbac.RoleUser)}, {Disabled: ptr(true)}} {
		if _, err := e.svc.UpdateUser(ctx, e.admin.ID, up, "root", ""); !errors.Is(err, auth.ErrLastAdmin) {
			t.Fatal(err)
		}
	}
	e.user("second", rbac.RoleAdmin)
	if _, err := e.svc.UpdateUser(ctx, e.admin.ID, auth.UserUpdate{Role: ptr(rbac.RoleUser)}, "root", ""); err != nil {
		t.Fatal(err)
	}
}

func TestAccountValidation(t *testing.T) {
	e := newEnv(t, nil)
	for name, n := range map[string]auth.NewUser{
		"nom":          {Username: "Bad Name", Role: rbac.RoleUser, Password: pw},
		"rôle":         {Username: "x", Role: "root", Password: pw},
		"mot de passe": {Username: "x", Role: rbac.RoleUser, Password: "court"},
		"email":        {Username: "x", Role: rbac.RoleUser, Password: pw, Email: "pas-un-email"},
		"nom affiché":  {Username: "x", Role: rbac.RoleUser, Password: pw, DisplayName: "<b>"},
	} {
		if _, err := e.svc.CreateUser(ctx, n, "root", ""); !errors.Is(err, auth.ErrInvalidInput) && !errors.Is(err, auth.ErrWeakPassword) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.svc.CreateUser(ctx, auth.NewUser{Username: "ROOT", Role: rbac.RoleUser, Password: pw}, "root", ""); !errors.Is(err, auth.ErrUserExists) {
		t.Fatal(err)
	}
	if _, err := e.svc.Bootstrap(ctx, "autre", pw); !errors.Is(err, auth.ErrAlreadyBootstrapped) {
		t.Fatal(err)
	}
	us, err := e.svc.Users(ctx)
	if err != nil || len(us) != 1 || us[0].PasswordHash != "" {
		t.Fatalf("%v %+v", err, us)
	}
}

func TestLogoutAndChangePassword(t *testing.T) {
	e := newEnv(t, nil)
	e.user("bob", rbac.RoleUser)
	tok, p := e.login("bob")
	if err := e.svc.Logout(ctx, p, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(ctx, tok.Access); !errors.Is(err, auth.ErrInvalidSession) {
		t.Fatal("session fermée acceptée")
	}

	tok, p = e.login("bob")
	if err := e.svc.ChangePassword(ctx, p, "faux mot de passe", "nouveau mot de passe", "x"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatal(err)
	}
	if err := e.svc.ChangePassword(ctx, p, pw, "court", "x"); !errors.Is(err, auth.ErrWeakPassword) {
		t.Fatal(err)
	}
	if err := e.svc.ChangePassword(ctx, p, pw, "nouveau mot de passe", "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(ctx, tok.Access); !errors.Is(err, auth.ErrInvalidSession) {
		t.Fatal("les sessions doivent être fermées")
	}
	if _, _, err := e.svc.Login(ctx, "bob", "nouveau mot de passe", "x"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ChangePassword(ctx, rbac.Principal{}, pw, "nouveau mot de passe", "x"); !errors.Is(err, rbac.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestRehashOnParamChange(t *testing.T) {
	e := newEnv(t, nil)
	before, _ := e.db.Accounts().UserByName(ctx, "root")
	stronger, err := auth.New(auth.Config{Store: e.db.Accounts(), SigningKey: []byte(strings.Repeat("k", 32)), Clock: e.clk.Now,
		Argon2: auth.Argon2Params{Memory: 128, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := stronger.Login(ctx, "root", pw, "x"); err != nil {
		t.Fatal(err)
	}
	after, _ := e.db.Accounts().UserByName(ctx, "root")
	if after.PasswordHash == before.PasswordHash || !strings.Contains(after.PasswordHash, "m=128,t=2") {
		t.Fatal(after.PasswordHash)
	}
}

func TestNewValidates(t *testing.T) {
	db, _ := store.Open(filepath.Join(t.TempDir(), "x.db"))
	defer db.Close()
	if _, err := auth.New(auth.Config{Store: db.Accounts(), SigningKey: []byte("court")}); err == nil {
		t.Fatal("clé courte acceptée")
	}
	if _, err := auth.New(auth.Config{SigningKey: []byte(strings.Repeat("k", 32))}); err == nil {
		t.Fatal("store manquant accepté")
	}
}

// Les échecs de connexion ont la même durée, que le compte existe ou non,
// soit désactivé ou verrouillé : aucune énumération par le temps de réponse.
func TestLoginFailureTimingIsUniform(t *testing.T) {
	if testing.Short() {
		t.Skip("mesure de durée")
	}
	e := newEnv(t, func(c *auth.Config) {
		c.Argon2 = auth.Argon2Params{Memory: 16 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32} // coût réaliste mais court
		c.IPBurst, c.LockThreshold = 1<<20, 1<<20
	})
	e.user("bob", rbac.RoleUser)
	dis := e.user("carl", rbac.RoleUser)
	e.svc.UpdateUser(ctx, dis.ID, auth.UserUpdate{Disabled: ptr(true)}, "root", "")
	locked := e.user("dora", rbac.RoleUser)
	u, _ := e.db.Accounts().UserByID(ctx, locked.ID)
	u.LockedUntil = e.clk.Now().Add(24 * time.Hour)
	e.db.Accounts().UpdateUser(ctx, u)

	cases := map[string]string{"inconnu": "nobody", "mauvais mot de passe": "bob", "désactivé": "carl", "verrouillé": "dora"}
	samples := map[string][]time.Duration{}
	for i := 0; i < 40; i++ {
		for name, user := range cases {
			t0 := time.Now()
			if _, _, err := e.svc.Login(ctx, user, "mauvais mot de passe", "x"); !errors.Is(err, auth.ErrInvalidCredentials) {
				t.Fatal(err)
			}
			if i >= 5 { // échauffement
				samples[name] = append(samples[name], time.Since(t0))
			}
		}
	}
	med := func(ds []time.Duration) time.Duration {
		s := append([]time.Duration(nil), ds...)
		sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
		return s[len(s)/2]
	}
	ref := med(samples["mauvais mot de passe"])
	for name, s := range samples {
		m := med(s)
		t.Logf("%s : médiane %v", name, m)
		if d := m - ref; d > ref/10 || -d > ref/10 {
			t.Errorf("%s : %v contre %v pour un compte existant (écart > 10 %%)", name, m, ref)
		}
	}
}
