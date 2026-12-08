package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2Params sont les paramètres argon2id.
type Argon2Params struct {
	Memory  uint32 // Kio
	Time    uint32
	Threads uint8
	SaltLen int
	KeyLen  uint32
}

// DefaultArgon2 suit les recommandations OWASP (argon2id, 64 Mio, t=3).
func DefaultArgon2() Argon2Params {
	return Argon2Params{Memory: 64 * 1024, Time: 3, Threads: 2, SaltLen: 16, KeyLen: 32}
}

// Limites des mots de passe (en octets UTF-8 pour la borne haute : argon2
// accepte tout, mais une entrée énorme coûte cher).
const (
	MinPasswordLen = 12
	MaxPasswordLen = 256
)

// ErrWeakPassword : mot de passe hors des limites.
var ErrWeakPassword = fmt.Errorf("mot de passe : %d caractères minimum, %d octets maximum", MinPasswordLen, MaxPasswordLen)

// CheckPassword applique la politique de mot de passe.
func CheckPassword(pw string) error {
	if !utf8.ValidString(pw) || utf8.RuneCountInString(pw) < MinPasswordLen || len(pw) > MaxPasswordLen {
		return ErrWeakPassword
	}
	return nil
}

var b64 = base64.RawStdEncoding

// hashPassword retourne la forme PHC : $argon2id$v=19$m=…,t=…,p=…$sel$hash.
func hashPassword(pw string, p Argon2Params) (string, error) {
	salt := make([]byte, p.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Threads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

var errBadHash = errors.New("auth: empreinte de mot de passe illisible")

// parseHash relit une empreinte PHC argon2id.
func parseHash(h string) (p Argon2Params, salt, key []byte, err error) {
	parts := strings.Split(h, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return p, nil, nil, errBadHash
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return p, nil, nil, errBadHash
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Time, &p.Threads); err != nil {
		return p, nil, nil, errBadHash
	}
	// bornes : une empreinte aberrante ne doit pas pouvoir épuiser le serveur
	if p.Memory < 8 || p.Memory > 1024*1024 || p.Time < 1 || p.Time > 20 || p.Threads < 1 || p.Threads > 16 {
		return p, nil, nil, errBadHash
	}
	if salt, err = b64.DecodeString(parts[4]); err != nil || len(salt) < 8 {
		return p, nil, nil, errBadHash
	}
	if key, err = b64.DecodeString(parts[5]); err != nil || len(key) < 16 || len(key) > 64 {
		return p, nil, nil, errBadHash
	}
	p.SaltLen, p.KeyLen = len(salt), uint32(len(key))
	return p, salt, key, nil
}

// verifyPassword compare en temps constant. needsRehash signale des
// paramètres différents de want.
func verifyPassword(pw, h string, want Argon2Params) (ok, needsRehash bool, err error) {
	p, salt, key, err := parseHash(h)
	if err != nil {
		return false, false, err
	}
	got := argon2.IDKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	ok = subtle.ConstantTimeCompare(got, key) == 1
	needsRehash = p.Memory != want.Memory || p.Time != want.Time || p.Threads != want.Threads || p.KeyLen != want.KeyLen
	return ok, needsRehash, nil
}
