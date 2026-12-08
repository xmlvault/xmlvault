package api

import (
	_ "embed"
	"net/http"
	"strconv"
	"time"

	"github.com/xmlvault/xmlvault/internal/audit"
	"github.com/xmlvault/xmlvault/internal/auth"
	"github.com/xmlvault/xmlvault/internal/rbac"
	"github.com/xmlvault/xmlvault/internal/serviceadmin"
)

//go:embed openapi.json
var openapiSpec []byte

func (s *Server) openapi(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Write(openapiSpec)
}

// --- Session -------------------------------------------------------------

// setSession pose les cookies : jeton d'accès pour /api, refresh token
// limité aux routes d'authentification.
func setSession(w http.ResponseWriter, t auth.Tokens) {
	http.SetCookie(w, &http.Cookie{Name: CookieAccess, Value: t.Access, Path: "/api/", Expires: t.AccessExpires,
		MaxAge: int(time.Until(t.AccessExpires).Seconds()), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	http.SetCookie(w, &http.Cookie{Name: CookieRefresh, Value: t.Refresh, Path: "/api/v1/auth/", Expires: t.RefreshExpires,
		MaxAge: int(time.Until(t.RefreshExpires).Seconds()), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

func clearSession(w http.ResponseWriter) {
	for name, path := range map[string]string{CookieAccess: "/api/", CookieRefresh: "/api/v1/auth/"} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: path, MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	}
}

func (s *Server) meOf(p rbac.Principal, csrf string) meDTO {
	d := me(p, csrf)
	d.DrawioURL = s.cfg.DrawioURL
	return d
}

func me(p rbac.Principal, csrf string) meDTO {
	d := meDTO{Username: p.Username, DisplayName: p.DisplayName, Email: p.Email, Role: string(p.Role), Areas: []string{}, CSRF: csrf}
	if rbac.Allowed(p, rbac.PublicRead) {
		d.Areas = append(d.Areas, "public")
	}
	if rbac.Allowed(p, rbac.SecureRead) {
		d.Areas = append(d.Areas, "secure")
	}
	if rbac.Allowed(p, rbac.SyncAdmin) {
		d.Areas = append(d.Areas, "admin")
	}
	return d
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decode(w, r, &in) {
		return
	}
	t, p, err := s.cfg.Auth.Login(r.Context(), in.Username, in.Password, s.clientIP(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setSession(w, t)
	writeJSON(w, http.StatusOK, s.meOf(p, t.CSRF))
}

func (s *Server) refresh(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(CookieRefresh)
	if err != nil {
		clearSession(w)
		writeError(w, http.StatusUnauthorized, "unauthenticated", "authentification requise")
		return
	}
	t, p, err := s.cfg.Auth.Refresh(r.Context(), c.Value, s.clientIP(r))
	if err != nil {
		clearSession(w)
		s.fail(w, r, err)
		return
	}
	setSession(w, t)
	writeJSON(w, http.StatusOK, s.meOf(p, t.CSRF))
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	err := s.cfg.Auth.Logout(r.Context(), principalOf(r), s.clientIP(r))
	clearSession(w)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	writeJSON(w, http.StatusOK, s.meOf(p, s.cfg.Auth.CSRFToken(p)))
}

func (s *Server) password(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decode(w, r, &in) {
		return
	}
	if err := s.cfg.Auth.ChangePassword(r.Context(), principalOf(r), in.Current, in.New, s.clientIP(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	clearSession(w) // toutes les sessions sont fermées : se reconnecter
	w.WriteHeader(http.StatusNoContent)
}

// --- Secure --------------------------------------------------------------

func (s *Server) secureSync(w http.ResponseWriter, r *http.Request) {
	v, err := s.cfg.Secure.SyncStatus(principalOf(r))
	s.reply(w, r, err, func() any { return secureSync(v) })
}

// --- Admin ---------------------------------------------------------------

func (s *Server) adminSync(w http.ResponseWriter, r *http.Request) {
	st, err := s.cfg.Admin.SyncStatus(principalOf(r))
	s.reply(w, r, err, func() any { return adminSync(st) })
}

func (s *Server) adminTrigger(w http.ResponseWriter, r *http.Request) {
	if err := s.cfg.Admin.TriggerSync(principalOf(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) adminConflicts(w http.ResponseWriter, r *http.Request) {
	offset, limit, ok := page(w, r, "offset")
	if !ok {
		return
	}
	cs, err := s.cfg.Admin.Conflicts(principalOf(r), offset, limit)
	s.reply(w, r, err, func() any {
		out := make([]conflictDTO, 0, len(cs))
		for _, c := range cs {
			out = append(out, conflict(c))
		}
		return out
	})
}

func (s *Server) adminConflict(w http.ResponseWriter, r *http.Request) {
	c, err := s.cfg.Admin.Conflict(principalOf(r), r.PathValue("id"))
	s.reply(w, r, err, func() any { return conflict(*c) })
}

type arbitrationIn struct {
	Decisions []decisionDTO `json:"decisions"`
	Manual    *string       `json:"manual"`
	Message   string        `json:"message"`
}

func (a arbitrationIn) toService(id string) serviceadmin.Arbitration {
	out := serviceadmin.Arbitration{ConflictID: id, Decisions: decisionsIn(a.Decisions), Message: a.Message}
	if a.Manual != nil {
		out.Manual = []byte(*a.Manual)
	}
	return out
}

func (s *Server) adminPreview(w http.ResponseWriter, r *http.Request) {
	var in arbitrationIn
	if !decode(w, r, &in) {
		return
	}
	pv, file, err := s.cfg.Admin.PreviewFile(r.Context(), principalOf(r), in.toService(r.PathValue("id")))
	s.reply(w, r, err, func() any {
		return previewDTO{ConflictID: pv.ConflictID, Before: string(pv.Before), After: string(pv.After), Changes: changes(pv.Changes), Decisions: decisionsOut(pv.Decisions), AfterFile: string(file)}
	})
}

func (s *Server) adminResolve(w http.ResponseWriter, r *http.Request) {
	var in arbitrationIn
	if !decode(w, r, &in) {
		return
	}
	res, err := s.cfg.Admin.Resolve(r.Context(), principalOf(r), in.toService(r.PathValue("id")), s.clientIP(r))
	s.reply(w, r, err, func() any {
		return resultDTO{Outcome: string(res.Outcome), PublicCommit: res.PublicCommit, MergeCommit: res.MergeCommit}
	})
}

func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request) {
	us, err := s.cfg.Admin.Users(r.Context(), principalOf(r))
	s.reply(w, r, err, func() any {
		out := make([]userDTO, 0, len(us))
		for _, u := range us {
			out = append(out, user(u))
		}
		return out
	})
}

func (s *Server) adminCreateUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username    string `json:"username"`
		DisplayName string `json:"displayName"`
		Email       string `json:"email"`
		Role        string `json:"role"`
		Password    string `json:"password"`
	}
	if !decode(w, r, &in) {
		return
	}
	u, err := s.cfg.Admin.CreateUser(r.Context(), principalOf(r), auth.NewUser{Username: in.Username, DisplayName: in.DisplayName,
		Email: in.Email, Role: rbac.Role(in.Role), Password: in.Password}, s.clientIP(r))
	s.replyStatus(w, r, http.StatusCreated, err, func() any { return user(u) })
}

func (s *Server) adminUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		notFound(w)
		return
	}
	var in struct {
		DisplayName *string `json:"displayName"`
		Email       *string `json:"email"`
		Role        *string `json:"role"`
		Disabled    *bool   `json:"disabled"`
		Password    *string `json:"password"`
		Unlock      bool    `json:"unlock"`
	}
	if !decode(w, r, &in) {
		return
	}
	up := auth.UserUpdate{DisplayName: in.DisplayName, Email: in.Email, Disabled: in.Disabled, Password: in.Password, Unlock: in.Unlock}
	if in.Role != nil {
		role := rbac.Role(*in.Role)
		up.Role = &role
	}
	u, err := s.cfg.Admin.UpdateUser(r.Context(), principalOf(r), id, up, s.clientIP(r))
	s.reply(w, r, err, func() any { return user(u) })
}

func (s *Server) adminAudit(w http.ResponseWriter, r *http.Request) {
	offset, limit, ok := page(w, r, "offset")
	if !ok {
		return
	}
	q := r.URL.Query()
	aq := audit.Query{Offset: offset, Limit: limit, Actor: q.Get("actor"), Action: q.Get("action"), Level: q.Get("level")}
	for name, dst := range map[string]*time.Time{"since": &aq.Since, "until": &aq.Until} {
		if v := q.Get(name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid", "date invalide (RFC 3339 attendu) : "+name)
				return
			}
			*dst = t
		}
	}
	evs, err := s.cfg.Admin.Audit(r.Context(), principalOf(r), aq)
	s.reply(w, r, err, func() any {
		out := make([]auditDTO, 0, len(evs))
		for _, e := range evs {
			out = append(out, auditEvent(e))
		}
		return out
	})
}

func (s *Server) adminWatchers(w http.ResponseWriter, r *http.Request) {
	ws, err := s.cfg.Admin.Watchers(principalOf(r))
	s.reply(w, r, err, func() any {
		out := make([]watcherDTO, 0, len(ws))
		for _, x := range ws {
			out = append(out, watcher(x))
		}
		return out
	})
}
