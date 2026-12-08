package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Jeton d'accès : JWT HS256 court. L'en-tête est fixe et comparé octet à
// octet : aucun autre algorithme (none, RS256…) ne peut être négocié.
const (
	tokenIssuer   = "xmlvault"
	tokenAudience = "xmlvault-web"
)

var (
	b64u        = base64.RawURLEncoding
	tokenHeader = b64u.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))

	errToken = errors.New("auth: jeton invalide")
)

type claims struct {
	Iss string `json:"iss"`
	Aud string `json:"aud"`
	Sub string `json:"sub"` // id du compte
	Sid string `json:"sid"` // session
	Ver int64  `json:"ver"` // version de jetons du compte
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
}

// keys : sous-clés dérivées de la clé maîtresse, une par usage.
type keys struct {
	access, csrf []byte
}

func deriveKeys(master []byte) keys {
	d := func(label string) []byte {
		m := hmac.New(sha256.New, master)
		m.Write([]byte("xmlvault/" + label))
		return m.Sum(nil)
	}
	return keys{access: d("access-token"), csrf: d("csrf")}
}

func sign(key []byte, s string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return b64u.EncodeToString(m.Sum(nil))
}

func (k keys) issue(c claims) (string, error) {
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	unsigned := tokenHeader + "." + b64u.EncodeToString(body)
	return unsigned + "." + sign(k.access, unsigned), nil
}

func (k keys) parse(tok string, now time.Time) (claims, error) {
	var c claims
	if len(tok) > 2048 {
		return c, errToken
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[0] != tokenHeader {
		return c, errToken
	}
	want := sign(k.access, parts[0]+"."+parts[1])
	if !hmac.Equal([]byte(want), []byte(parts[2])) {
		return c, errToken
	}
	body, err := b64u.DecodeString(parts[1])
	if err != nil {
		return c, errToken
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, errToken
	}
	if c.Iss != tokenIssuer || c.Aud != tokenAudience || c.Sid == "" || c.Exp <= now.Unix() || c.Iat > now.Unix()+60 {
		return c, errToken
	}
	if id, err := strconv.ParseInt(c.Sub, 10, 64); err != nil || id <= 0 {
		return c, errToken
	}
	return c, nil
}

// csrfToken lie un jeton CSRF à une session (double soumission signée).
func (k keys) csrfToken(sessionID string) string { return sign(k.csrf, sessionID) }

// randomToken retourne n octets aléatoires en base64url.
func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b64u.EncodeToString(b), nil
}

// hashRefresh : seule l'empreinte d'un refresh token est stockée.
func hashRefresh(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}
