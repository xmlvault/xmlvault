// Package api expose l'API REST JSON (/api/v1, décrite par openapi.json) et
// sert l'interface web.
//
// Ordre de traitement d'une requête API, choisi pour ne rien laisser deviner :
//  1. en-têtes de sécurité ;
//  2. requête modifiante : contrôle Origin / Sec-Fetch-Site ;
//  3. hors routes publiques : authentification (401 identique partout) ;
//  4. requête modifiante authentifiée : jeton CSRF (403 identique partout) ;
//  5. route inconnue, méthode inconnue ou permission manquante : le MÊME 404,
//     avant toute lecture de paramètre ou de corps ;
//  6. seulement ensuite : validation des entrées et appel du service (qui
//     revérifie la permission).
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/auth"
	"github.com/xmlvault/xmlvault/internal/domain"
	"github.com/xmlvault/xmlvault/internal/gitbackend"
	"github.com/xmlvault/xmlvault/internal/ingest"
	"github.com/xmlvault/xmlvault/internal/orchestrator"
	"github.com/xmlvault/xmlvault/internal/ratelimit"
	"github.com/xmlvault/xmlvault/internal/rbac"
	"github.com/xmlvault/xmlvault/internal/serviceadmin"
	"github.com/xmlvault/xmlvault/internal/servicepublic"
	"github.com/xmlvault/xmlvault/internal/servicesecure"
)

// Noms des cookies.
const (
	CookieAccess  = "xv_access"
	CookieRefresh = "xv_refresh"
	HeaderCSRF    = "X-CSRF-Token"

	defaultBody = 64 << 10 // corps JSON ordinaires
	largeBody   = 16 << 20 // arbitrage manuel (document secure complet)
)

// Config configure le serveur HTTP.
type Config struct {
	Auth   *auth.Service
	Public *servicepublic.Service
	Secure *servicesecure.Service
	Admin  *serviceadmin.Service
	Web    http.Handler // interface web (internal/web) ; facultatif

	// TrustProxy : prendre l'adresse cliente dans X-Forwarded-For (dernier
	// élément), seulement derrière un proxy de confiance.
	TrustProxy bool
	// Origin attendue des requêtes modifiantes (ex. https://vault.exemple.org) ;
	// vide : l'hôte de la requête en https.
	Origin string
	Logf   func(format string, args ...any) // défaut : log.Printf
	Audit  audit.Logger                     // défaut : aucun audit

	// Limite globale par adresse IP sur /api (en plus de celle de la
	// connexion) : RateBurst requêtes, puis une toutes les RateInterval.
	RateBurst    int           // défaut 200
	RateInterval time.Duration // défaut 50 ms (20 requêtes/s)

	// DrawioURL : origine d'un serveur draw.io (ex. https://vault.exemple.org:8444)
	// que l'interface web intègre (iframe, mode embed) pour éditer le fichier
	// du dossier. Vide : pas d'éditeur, et la CSP n'autorise aucun cadre.
	DrawioURL string
}

// Server est le gestionnaire HTTP.
type Server struct {
	cfg   Config
	csp   string
	mux   *http.ServeMux
	table []route // routes déclarées (test de conformité OpenAPI)
	rate  *ratelimit.Limiter
}

type ctxKey struct{}

func principalOf(r *http.Request) rbac.Principal {
	p, _ := r.Context().Value(ctxKey{}).(rbac.Principal)
	return p
}

// level : opérations communes de servicepublic et servicesecure.
type level interface {
	Pending(p rbac.Principal) (ingest.Pending, error)
	Rescan(ctx context.Context, p rbac.Principal) (ingest.Pending, error)
	Commit(ctx context.Context, p rbac.Principal, expectedFileHash, message string) (gitbackend.CommitInfo, error)
	Log(ctx context.Context, p rbac.Principal, skip, limit int) ([]gitbackend.CommitInfo, error)
	Diff(ctx context.Context, p rbac.Principal, from, to string) ([]domain.Change, error)
	Tags(ctx context.Context, p rbac.Principal) ([]gitbackend.TagInfo, error)
	CreateTag(ctx context.Context, p rbac.Principal, name, version, message string) (gitbackend.TagInfo, error)
	Restore(ctx context.Context, p rbac.Principal, version, message string, discardPending bool) (ingest.RestoreResult, error)
	File(ctx context.Context, p rbac.Principal) (ingest.WorkingFile, error)
	FileAt(ctx context.Context, p rbac.Principal, version string) (ingest.WorkingFile, error)
	SaveFile(ctx context.Context, p rbac.Principal, baseHash string, data []byte) (ingest.WorkingFile, ingest.Pending, error)
}

// New construit le serveur.
func New(cfg Config) (*Server, error) {
	if cfg.Auth == nil || cfg.Public == nil || cfg.Secure == nil || cfg.Admin == nil {
		return nil, errors.New("api: configuration incomplète")
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	if cfg.Audit == nil {
		cfg.Audit = audit.Nop{}
	}
	if cfg.RateBurst <= 0 {
		cfg.RateBurst = 200
	}
	if cfg.RateInterval <= 0 {
		cfg.RateInterval = 50 * time.Millisecond
	}
	frame := ""
	if cfg.DrawioURL != "" {
		origin, err := EditorOrigin(cfg.DrawioURL)
		if err != nil {
			return nil, err
		}
		cfg.DrawioURL = origin
		frame = " frame-src " + origin + ";"
	}
	s := &Server{cfg: cfg, mux: http.NewServeMux(), rate: ratelimit.New(cfg.RateBurst, cfg.RateInterval),
		csp: "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self';" + frame + " form-action 'self'; frame-ancestors 'none'; base-uri 'none'"}
	s.routes()
	return s, nil
}

// route est une entrée de l'API : perm vide = authentification seule ;
// public = aucune authentification.
type route struct {
	method, path string
	perm         rbac.Permission
	public       bool
	maxBody      int64
	h            func(w http.ResponseWriter, r *http.Request)
}

func (s *Server) add(rt route) {
	if rt.maxBody == 0 {
		rt.maxBody = defaultBody
	}
	s.table = append(s.table, rt)
	h := rt.h
	s.mux.HandleFunc(rt.method+" "+rt.path, func(w http.ResponseWriter, r *http.Request) {
		if !rt.public && rt.perm != "" && !rbac.Allowed(principalOf(r), rt.perm) {
			s.denied(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, rt.maxBody)
		h(w, r)
	})
}

func (s *Server) routes() {
	s.add(route{method: "POST", path: "/api/v1/auth/login", public: true, h: s.login})
	s.add(route{method: "POST", path: "/api/v1/auth/refresh", public: true, h: s.refresh})
	s.add(route{method: "GET", path: "/api/v1/openapi.json", public: true, h: s.openapi})
	s.add(route{method: "POST", path: "/api/v1/auth/logout", h: s.logout})
	s.add(route{method: "GET", path: "/api/v1/auth/me", h: s.me})
	s.add(route{method: "POST", path: "/api/v1/auth/password", perm: rbac.AccountSelf, h: s.password})

	s.levelRoutes("public", s.cfg.Public, rbac.PublicRead, rbac.PublicWrite)
	s.levelRoutes("secure", s.cfg.Secure, rbac.SecureRead, rbac.SecureWrite)
	s.add(route{method: "GET", path: "/api/v1/secure/sync", perm: rbac.SyncRead, h: s.secureSync})

	s.add(route{method: "GET", path: "/api/v1/admin/sync", perm: rbac.SyncAdmin, h: s.adminSync})
	s.add(route{method: "POST", path: "/api/v1/admin/sync/trigger", perm: rbac.SyncAdmin, h: s.adminTrigger})
	s.add(route{method: "GET", path: "/api/v1/admin/conflicts", perm: rbac.SyncAdmin, h: s.adminConflicts})
	s.add(route{method: "GET", path: "/api/v1/admin/conflicts/{id}", perm: rbac.SyncAdmin, h: s.adminConflict})
	s.add(route{method: "POST", path: "/api/v1/admin/conflicts/{id}/preview", perm: rbac.SyncAdmin, maxBody: largeBody, h: s.adminPreview})
	s.add(route{method: "POST", path: "/api/v1/admin/conflicts/{id}/resolve", perm: rbac.SyncAdmin, maxBody: largeBody, h: s.adminResolve})
	s.add(route{method: "GET", path: "/api/v1/admin/users", perm: rbac.UsersManage, h: s.adminUsers})
	s.add(route{method: "POST", path: "/api/v1/admin/users", perm: rbac.UsersManage, h: s.adminCreateUser})
	s.add(route{method: "PATCH", path: "/api/v1/admin/users/{id}", perm: rbac.UsersManage, h: s.adminUpdateUser})
	s.add(route{method: "GET", path: "/api/v1/admin/audit", perm: rbac.AuditRead, h: s.adminAudit})
	s.add(route{method: "GET", path: "/api/v1/admin/watchers", perm: rbac.SystemRead, h: s.adminWatchers})
}

func (s *Server) levelRoutes(name string, svc level, read, write rbac.Permission) {
	base := "/api/v1/" + name
	s.add(route{method: "GET", path: base + "/pending", perm: read, h: func(w http.ResponseWriter, r *http.Request) {
		p, err := svc.Pending(principalOf(r))
		s.reply(w, r, err, func() any { return pending(p) })
	}})
	s.add(route{method: "POST", path: base + "/pending/rescan", perm: write, h: func(w http.ResponseWriter, r *http.Request) {
		p, err := svc.Rescan(r.Context(), principalOf(r))
		s.reply(w, r, err, func() any { return pending(p) })
	}})
	s.add(route{method: "GET", path: base + "/commits", perm: read, h: func(w http.ResponseWriter, r *http.Request) {
		skip, limit, ok := page(w, r, "skip")
		if !ok {
			return
		}
		cs, err := svc.Log(r.Context(), principalOf(r), skip, limit)
		s.reply(w, r, err, func() any {
			out := make([]commitDTO, 0, len(cs))
			for _, c := range cs {
				out = append(out, commit(c))
			}
			return out
		})
	}})
	s.add(route{method: "POST", path: base + "/commits", perm: write, h: func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			FileHash string `json:"fileHash"`
			Message  string `json:"message"`
		}
		if !decode(w, r, &in) {
			return
		}
		c, err := svc.Commit(r.Context(), principalOf(r), in.FileHash, in.Message)
		s.replyStatus(w, r, http.StatusCreated, err, func() any { return commit(c) })
	}})
	s.add(route{method: "GET", path: base + "/diff", perm: read, h: func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		cs, err := svc.Diff(r.Context(), principalOf(r), q.Get("from"), q.Get("to"))
		s.reply(w, r, err, func() any { return changes(cs) })
	}})
	s.add(route{method: "GET", path: base + "/tags", perm: read, h: func(w http.ResponseWriter, r *http.Request) {
		ts, err := svc.Tags(r.Context(), principalOf(r))
		s.reply(w, r, err, func() any {
			out := make([]tagDTO, 0, len(ts))
			for _, t := range ts {
				out = append(out, tag(t))
			}
			return out
		})
	}})
	s.add(route{method: "POST", path: base + "/tags", perm: write, h: func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Message string `json:"message"`
		}
		if !decode(w, r, &in) {
			return
		}
		t, err := svc.CreateTag(r.Context(), principalOf(r), in.Name, in.Version, in.Message)
		s.replyStatus(w, r, http.StatusCreated, err, func() any { return tag(t) })
	}})
	s.add(route{method: "GET", path: base + "/file", perm: read, h: func(w http.ResponseWriter, r *http.Request) {
		var f ingest.WorkingFile
		var err error
		if v := r.URL.Query().Get("version"); v != "" {
			f, err = svc.FileAt(r.Context(), principalOf(r), v)
		} else {
			f, err = svc.File(r.Context(), principalOf(r))
		}
		s.reply(w, r, err, func() any { return workingFile(f) })
	}})
	s.add(route{method: "PUT", path: base + "/file", perm: write, maxBody: largeBody, h: func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			BaseHash string `json:"baseHash"`
			Content  string `json:"content"`
		}
		if !decode(w, r, &in) {
			return
		}
		f, p, err := svc.SaveFile(r.Context(), principalOf(r), in.BaseHash, []byte(in.Content))
		s.reply(w, r, err, func() any { return savedDTO{File: workingFile(f), Pending: pending(p)} })
	}})
	s.add(route{method: "POST", path: base + "/restore", perm: write, h: func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Version        string `json:"version"`
			Message        string `json:"message"`
			DiscardPending bool   `json:"discardPending"`
		}
		if !decode(w, r, &in) {
			return
		}
		res, err := svc.Restore(r.Context(), principalOf(r), in.Version, in.Message, in.DiscardPending)
		s.replyStatus(w, r, http.StatusCreated, err, func() any {
			return restoreDTO{Commit: commit(res.Commit), Skipped: changes(res.Skipped)}
		})
	}})
}

// ServeHTTP applique les contrôles communs puis route.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	logp := r.URL.Path
	if strings.HasPrefix(logp, "/api/") {
		logp = "/api/…" // remplacé par le motif de route une fois connu
	}
	defer func() {
		if v := recover(); v != nil {
			s.cfg.Logf("api: panique sur %s %s : %v", r.Method, r.URL.Path, v)
			if !sw.wrote {
				writeError(sw, http.StatusInternalServerError, "internal", "erreur interne")
			}
		}
		// journal sans données sensibles : ni requête, ni corps, ni identité
		s.cfg.Logf("http %s %s %d %s", r.Method, logp, sw.status, time.Since(start).Round(time.Millisecond))
	}()
	securityHeaders(sw.Header(), s.csp)

	if !strings.HasPrefix(r.URL.Path, "/api/") {
		if s.cfg.Web != nil && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			s.cfg.Web.ServeHTTP(sw, r)
			return
		}
		notFound(sw)
		return
	}
	sw.Header().Set("Cache-Control", "no-store")
	if !s.rate.Allow(s.clientIP(r), time.Now()) {
		sw.Header().Set("Retry-After", "1")
		writeError(sw, http.StatusTooManyRequests, "rate_limited", "trop de requêtes")
		return
	}

	mutating := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
	if mutating && !s.sameOrigin(r) {
		writeError(sw, http.StatusForbidden, "forbidden", "origine refusée")
		return
	}
	_, pattern := s.mux.Handler(r)
	if _, p, ok := strings.Cut(pattern, " "); ok {
		logp = p
	}
	publicRoute := pattern == "POST /api/v1/auth/login" || pattern == "POST /api/v1/auth/refresh" || pattern == "GET /api/v1/openapi.json"
	if !publicRoute {
		p, ok := s.authenticate(r)
		if !ok {
			writeError(sw, http.StatusUnauthorized, "unauthenticated", "authentification requise")
			return
		}
		if mutating && !s.cfg.Auth.CheckCSRF(p, r.Header.Get(HeaderCSRF)) {
			writeError(sw, http.StatusForbidden, "csrf", "jeton CSRF manquant ou invalide")
			return
		}
		p.IP = s.clientIP(r)
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, p))
	} else if mutating && !isJSON(r) {
		// connexion : un formulaire d'un autre site ne peut pas poster du JSON sans pré-vol CORS
		writeError(sw, http.StatusUnsupportedMediaType, "unsupported_media_type", "corps JSON attendu")
		return
	}
	if pattern == "" { // route ou méthode inconnue : pas de 405 (qui révélerait la route)
		s.denied(sw, r)
		return
	}
	s.mux.ServeHTTP(sw, r) // renseigne r.PathValue
}

// logPath : motif de la route (identifiants de ressource non journalisés).
func logPath(r *http.Request) string {
	if _, p, ok := strings.Cut(r.Pattern, " "); ok {
		return p
	}
	return "/api/…"
}

func isJSON(r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	mt, _, _ := strings.Cut(ct, ";")
	return strings.EqualFold(strings.TrimSpace(mt), "application/json")
}

func (s *Server) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // client non navigateur ; le CSRF reste exigé
	}
	want := s.cfg.Origin
	if want == "" {
		want = "https://" + r.Host
	}
	o, err := url.Parse(origin)
	if err != nil {
		return false
	}
	w, err := url.Parse(want)
	if err != nil {
		return false
	}
	return o.Scheme == w.Scheme && strings.EqualFold(o.Host, w.Host)
}

func (s *Server) authenticate(r *http.Request) (rbac.Principal, bool) {
	c, err := r.Cookie(CookieAccess)
	if err != nil || c.Value == "" {
		return rbac.Principal{}, false
	}
	p, err := s.cfg.Auth.Authenticate(r.Context(), c.Value)
	return p, err == nil
}

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// EditorOrigin valide l'adresse du serveur draw.io et la réduit à son
// origine (schéma, hôte, port) : https obligatoire (http seulement vers
// localhost), ni identifiants, ni chemin, ni paramètres.
func EditorOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	bad := err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") ||
		strings.ContainsAny(u.Host, " ;'\"")
	if !bad {
		switch u.Scheme {
		case "https":
		case "http":
			h := u.Hostname()
			bad = h != "localhost" && h != "127.0.0.1" && h != "::1"
		default:
			bad = true
		}
	}
	if bad {
		return "", fmt.Errorf("api: adresse draw.io invalide %q (attendu : https://hôte[:port])", raw)
	}
	return u.Scheme + "://" + u.Host, nil
}

// securityHeaders : CSP stricte (aucun script ni style en ligne), HSTS, etc.
func securityHeaders(h http.Header, csp string) {
	h.Set("Content-Security-Policy", csp)
	h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status, w.wrote = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

// --- Réponses ------------------------------------------------------------

type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, errorBody{Error: code, Message: msg})
}

// denied répond à une requête authentifiée hors périmètre OU vers une route
// inexistante : même audit (même coût), même réponse.
func (s *Server) denied(w http.ResponseWriter, r *http.Request) {
	if p := principalOf(r); p.Authenticated() {
		path := r.URL.Path
		if len(path) > 200 {
			path = path[:200]
		}
		s.cfg.Audit.Record(audit.Event{Actor: p.Username, Action: audit.ActionAccessDenied, Level: "api", IP: p.IP, Detail: r.Method + " " + path})
	}
	notFound(w)
}

// notFound est LA réponse unique pour « inexistant » comme pour « hors périmètre ».
func notFound(w http.ResponseWriter) { writeError(w, http.StatusNotFound, "not_found", "introuvable") }

func (s *Server) reply(w http.ResponseWriter, r *http.Request, err error, body func() any) {
	s.replyStatus(w, r, http.StatusOK, err, body)
}

func (s *Server) replyStatus(w http.ResponseWriter, r *http.Request, status int, err error, body func() any) {
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, status, body())
}

// fail traduit une erreur de service. Seules les erreurs de validation
// connues renvoient leur message ; le reste est journalisé et masqué.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var mbe *http.MaxBytesError
	switch {
	case errors.Is(err, rbac.ErrNotFound), errors.Is(err, orchestrator.ErrNoConflict):
		notFound(w)
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid_credentials", auth.ErrInvalidCredentials.Error())
	case errors.Is(err, auth.ErrInvalidSession):
		writeError(w, http.StatusUnauthorized, "unauthenticated", "authentification requise")
	case errors.Is(err, auth.ErrRateLimited):
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "rate_limited", auth.ErrRateLimited.Error())
	case errors.As(err, &mbe):
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "requête trop volumineuse")
	case errors.Is(err, ingest.ErrNothingToCommit):
		writeError(w, http.StatusConflict, "nothing_to_commit", ingest.ErrNothingToCommit.Error())
	case errors.Is(err, ingest.ErrStale):
		writeError(w, http.StatusConflict, "stale", ingest.ErrStale.Error())
	case errors.Is(err, ingest.ErrPendingChanges):
		writeError(w, http.StatusConflict, "pending_changes", ingest.ErrPendingChanges.Error())
	case errors.Is(err, ingest.ErrInvalidContent):
		writeError(w, http.StatusUnprocessableEntity, "invalid_content", err.Error())
	case errors.Is(err, domain.ErrTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", domain.ErrTooLarge.Error())
	case errors.Is(err, ingest.ErrRejected):
		writeError(w, http.StatusUnprocessableEntity, "rejected", ingest.ErrRejected.Error())
	case errors.Is(err, orchestrator.ErrConflictStale):
		writeError(w, http.StatusConflict, "conflict_stale", "le conflit a changé : rechargez-le")
	case errors.Is(err, auth.ErrUserExists):
		writeError(w, http.StatusConflict, "user_exists", auth.ErrUserExists.Error())
	case errors.Is(err, auth.ErrLastAdmin):
		writeError(w, http.StatusConflict, "last_admin", auth.ErrLastAdmin.Error())
	case errors.Is(err, gitbackend.ErrInvalidInput), errors.Is(err, auth.ErrInvalidInput), errors.Is(err, auth.ErrWeakPassword), errors.Is(err, domain.ErrDecision):
		writeError(w, http.StatusBadRequest, "invalid", err.Error())
	case errors.Is(err, gitbackend.ErrBranchDrift):
		s.cfg.Logf("api: %s %s : %v", r.Method, logPath(r), err)
		writeError(w, http.StatusServiceUnavailable, "unavailable", "service arrêté par sécurité")
	case errors.Is(err, context.Canceled):
		writeError(w, http.StatusServiceUnavailable, "unavailable", "requête interrompue")
	default:
		s.cfg.Logf("api: %s %s : %v", r.Method, logPath(r), err)
		writeError(w, http.StatusInternalServerError, "internal", "erreur interne")
	}
}

// decode lit un corps JSON strict (champs inconnus refusés).
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if !isJSON(r) {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "corps JSON attendu")
		return false
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil && dec.Decode(&struct{}{}) != io.EOF {
		err = errors.New("données après l'objet JSON")
	}
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", "requête trop volumineuse")
		} else {
			writeError(w, http.StatusBadRequest, "invalid", "JSON invalide")
		}
		return false
	}
	return true
}

// page lit offset (ou skip) et limit.
func page(w http.ResponseWriter, r *http.Request, offsetName string) (offset, limit int, ok bool) {
	q := r.URL.Query()
	parse := func(name string, def, max int) (int, bool) {
		v := q.Get(name)
		if v == "" {
			return def, true
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > max {
			return 0, false
		}
		return n, true
	}
	var ok1, ok2 bool
	offset, ok1 = parse(offsetName, 0, 1_000_000)
	limit, ok2 = parse("limit", 50, 500)
	if !ok1 || !ok2 {
		writeError(w, http.StatusBadRequest, "invalid", "pagination invalide")
		return 0, 0, false
	}
	return offset, limit, true
}
