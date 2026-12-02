package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// Core KDFs (stdlib only)
//
// PBKDF2 and HKDF are implemented from scratch on crypto/hmac and the SHA-2
// family (RFC 2898 / RFC 5869). scrypt, Argon2id and bcrypt are NOT part of the
// Go standard library (golang.org/x/crypto). To stay a single stdlib-only
// static binary this tool does NOT import them; the reference screen documents
// the exact parameters you would use with those memory-hard KDFs.
// ---------------------------------------------------------------------------

// pbkdf2 — RFC 2898 PBKDF2 using an HMAC PRF.
func pbkdf2(password, salt []byte, iter, keyLen int, h func() hash.Hash) []byte {
	prf := hmac.New(h, password)
	hLen := prf.Size()
	numBlocks := (keyLen + hLen - 1) / hLen
	dk := make([]byte, 0, numBlocks*hLen)
	buf := make([]byte, 4)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		buf[0] = byte(block >> 24)
		buf[1] = byte(block >> 16)
		buf[2] = byte(block >> 8)
		buf[3] = byte(block)
		prf.Write(buf)
		u := prf.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for i := range t {
				t[i] ^= u[i]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// hkdfExtract — RFC 5869 extract step.
func hkdfExtract(salt, ikm []byte, h func() hash.Hash) []byte {
	if len(salt) == 0 {
		salt = make([]byte, h().Size())
	}
	m := hmac.New(h, salt)
	m.Write(ikm)
	return m.Sum(nil)
}

// hkdfExpand — RFC 5869 expand step.
func hkdfExpand(prk, info []byte, length int, h func() hash.Hash) ([]byte, error) {
	hLen := h().Size()
	if length > 255*hLen {
		return nil, fmt.Errorf("requested length too large (max %d)", 255*hLen)
	}
	var okm, t []byte
	for i := 1; len(okm) < length; i++ {
		m := hmac.New(h, prk)
		m.Write(t)
		m.Write(info)
		m.Write([]byte{byte(i)})
		t = m.Sum(nil)
		okm = append(okm, t...)
	}
	return okm[:length], nil
}

func hashByName(n string) (func() hash.Hash, string) {
	switch strings.ToLower(strings.TrimSpace(n)) {
	case "sha512", "sha-512", "512":
		return sha512.New, "SHA-512"
	default:
		return sha256.New, "SHA-256"
	}
}

func randSalt(nbytes int) []byte { b := make([]byte, nbytes); rand.Read(b); return b }

func readSalt(label string) []byte {
	s := strings.TrimSpace(prompt(label + " (hex, blank = random 16 bytes)"))
	if s == "" {
		return randSalt(16)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		warnMsg("invalid hex, using a random 16-byte salt")
		return randSalt(16)
	}
	return b
}

// storageString builds the portable pbkdf2 hash string.
func storageString(hname string, iter int, salt, dk []byte) string {
	tag := strings.ToLower(strings.ReplaceAll(hname, "-", "")) // SHA-256 -> sha256
	return fmt.Sprintf("pbkdf2_%s$%d$%s$%s", tag,
		iter, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(dk))
}

// verifyStorage checks a password against a pbkdf2 storage string, constant-time.
func verifyStorage(stored, password string) (bool, error) {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || !strings.HasPrefix(parts[0], "pbkdf2_") {
		return false, fmt.Errorf("unrecognised storage format (want pbkdf2_sha256$iter$b64salt$b64key)")
	}
	hf, _ := hashByName(strings.TrimPrefix(parts[0], "pbkdf2_"))
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 {
		return false, fmt.Errorf("bad iteration count")
	}
	salt, e1 := base64.RawStdEncoding.DecodeString(parts[2])
	want, e2 := base64.RawStdEncoding.DecodeString(parts[3])
	if e1 != nil || e2 != nil || len(want) == 0 {
		return false, fmt.Errorf("bad base64 in stored string")
	}
	got := pbkdf2([]byte(password), salt, iter, len(want), hf)
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

func atoiDef(s string, def int) int {
	if v, e := strconv.Atoi(strings.TrimSpace(s)); e == nil && v > 0 {
		return v
	}
	return def
}

func saltFromHex(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return randSalt(16), nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid --salt hex: %v", err)
	}
	return b, nil
}
