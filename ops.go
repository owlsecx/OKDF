package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"
)

// ---------------------------------------------------------------------------
// Interactive handlers
// ---------------------------------------------------------------------------

func doPBKDF2() {
	clear()
	banner()
	header("PBKDF2 Key Derivation")
	pw := prompt("password / passphrase")
	salt := readSalt("salt")
	hf, hname := hashByName(prompt("PRF hash (sha256/sha512) [sha256]"))
	iter := atoiDef(prompt("iterations (default 200000)"), 200000)
	kl := atoiDef(prompt("key length bytes (default 32)"), 32)
	start := time.Now()
	dk := pbkdf2([]byte(pw), salt, iter, kl, hf)
	el := time.Since(start)
	clear()
	banner()
	okMsg("Derived key (PBKDF2-HMAC-" + hname + ")")
	fmt.Println()
	table([]string{"Field", "Value"}, [][]string{
		{"Algorithm", "PBKDF2-HMAC-" + hname},
		{"Iterations", strconv.Itoa(iter)},
		{"Salt (hex)", hex.EncodeToString(salt)},
		{"Key length", strconv.Itoa(kl) + " bytes"},
		{"Time", el.Round(time.Microsecond).String()},
		{"Key (hex)", hex.EncodeToString(dk)},
		{"Key (b64)", base64.StdEncoding.EncodeToString(dk)},
	})
	fmt.Println()
	info("portable storage string:")
	fmt.Println("  " + col(storageString(hname, iter, salt, dk), GY))
	pause()
}

func doHKDF() {
	clear()
	banner()
	header("HKDF (RFC 5869 extract-then-expand)")
	ikmS := prompt("input key material (ikm, plain text)")
	salt := readSalt("salt")
	hf, hname := hashByName(prompt("hash (sha256/sha512) [sha256]"))
	infoCtx := prompt("context/info string (optional)")
	length := atoiDef(prompt("output length bytes (default 32)"), 32)
	prk := hkdfExtract(salt, []byte(ikmS), hf)
	okm, err := hkdfExpand(prk, []byte(infoCtx), length, hf)
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	clear()
	banner()
	okMsg("HKDF output (HMAC-" + hname + ")")
	fmt.Println()
	table([]string{"Field", "Value"}, [][]string{
		{"Salt (hex)", hex.EncodeToString(salt)},
		{"PRK (hex)", hex.EncodeToString(prk)},
		{"Info", infoCtx},
		{"OKM length", strconv.Itoa(length) + " bytes"},
		{"OKM (hex)", hex.EncodeToString(okm)},
		{"OKM (b64)", base64.StdEncoding.EncodeToString(okm)},
	})
	pause()
}

func doVerify() {
	clear()
	banner()
	header("Verify Password vs Storage String")
	info("format: pbkdf2_sha256$<iter>$<b64salt>$<b64key>")
	fmt.Println()
	stored := prompt("stored string")
	pw := prompt("password to check")
	ok, err := verifyStorage(stored, pw)
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	if ok {
		okMsg("PASSWORD MATCH (constant-time compare)")
	} else {
		errMsg("password does NOT match")
	}
	pause()
}

func doBenchmark() {
	clear()
	banner()
	header("PBKDF2 Cost Calibration")
	info("Find the iteration count that reaches a target derivation time.")
	fmt.Println()
	target := atoiDef(prompt("target time in ms (default 250)"), 250)
	pw := []byte("benchmark-password")
	salt := randSalt(16)
	rows := [][]string{}
	for _, iter := range []int{10000, 50000, 100000, 200000, 400000, 800000} {
		start := time.Now()
		pbkdf2(pw, salt, iter, 32, sha256.New)
		el := time.Since(start)
		note := ""
		if el.Milliseconds() >= int64(target) {
			note = col("≥ target", GRN)
		}
		rows = append(rows, []string{strconv.Itoa(iter), el.Round(time.Microsecond).String(), note})
	}
	table([]string{"Iterations", "Time (SHA-256)", "Note"}, rows)
	fmt.Println()
	info(fmt.Sprintf("Pick the smallest iteration count whose time ≥ %d ms on your target hardware.", target))
	pause()
}

func doNotes() {
	clear()
	banner()
	header("KDF Reference")
	txt := `  PBKDF2  (RFC 2898)  — IMPLEMENTED here on crypto/hmac. OWASP: >= 600,000
                          iterations for PBKDF2-HMAC-SHA256 (2023 guidance).

  HKDF    (RFC 5869)  — IMPLEMENTED here. Use to derive several keys from one
                          high-entropy secret (NOT for low-entropy passwords).

  scrypt  (RFC 7914)  — NOT in Go stdlib. golang.org/x/crypto/scrypt.
                          Interactive params: N=32768, r=8, p=1, keyLen=32.

  Argon2id            — NOT in Go stdlib. golang.org/x/crypto/argon2.
                          OWASP: m=19MiB, t=2, p=1 (or m=64MiB, t=3, p=4).

  bcrypt              — NOT in Go stdlib. golang.org/x/crypto/bcrypt.
                          cost=12 is a common 2024+ baseline (max 72-byte pw).

  This tool stays single-file and stdlib-only by design: it offers the two
  HMAC-based KDFs natively and documents the memory-hard ones rather than
  pretending to run them.`
	fmt.Println(col(txt, GY))
	pause()
}

func cliPBKDF2(password, saltHex, hashName string, iter, klen int, quiet bool) int {
	if password == "" {
		errMsg("--pbkdf2 needs --password")
		return 2
	}
	salt, err := saltFromHex(saltHex)
	if err != nil {
		errMsg(err.Error())
		return 2
	}
	hf, hname := hashByName(hashName)
	dk := pbkdf2([]byte(password), salt, iter, klen, hf)
	if quiet {
		fmt.Println(hex.EncodeToString(dk))
		return 0
	}
	banner()
	okMsg("Derived key (PBKDF2-HMAC-" + hname + ")")
	fmt.Println()
	table([]string{"Field", "Value"}, [][]string{
		{"Algorithm", "PBKDF2-HMAC-" + hname},
		{"Iterations", strconv.Itoa(iter)},
		{"Salt (hex)", hex.EncodeToString(salt)},
		{"Key (hex)", hex.EncodeToString(dk)},
		{"Key (b64)", base64.StdEncoding.EncodeToString(dk)},
		{"Storage", storageString(hname, iter, salt, dk)},
	})
	return 0
}

func cliHKDF(ikm, saltHex, infoCtx, hashName string, length int, quiet bool) int {
	if ikm == "" {
		errMsg("--hkdf needs --ikm")
		return 2
	}
	salt, err := saltFromHex(saltHex)
	if err != nil {
		errMsg(err.Error())
		return 2
	}
	hf, hname := hashByName(hashName)
	prk := hkdfExtract(salt, []byte(ikm), hf)
	okm, err := hkdfExpand(prk, []byte(infoCtx), length, hf)
	if err != nil {
		errMsg(err.Error())
		return 2
	}
	if quiet {
		fmt.Println(hex.EncodeToString(okm))
		return 0
	}
	banner()
	okMsg("HKDF output (HMAC-" + hname + ")")
	fmt.Println()
	table([]string{"Field", "Value"}, [][]string{
		{"Salt (hex)", hex.EncodeToString(salt)},
		{"PRK (hex)", hex.EncodeToString(prk)},
		{"OKM (hex)", hex.EncodeToString(okm)},
		{"OKM (b64)", base64.StdEncoding.EncodeToString(okm)},
	})
	return 0
}
