// ============================================================
//
//	OKDF — Key-Derivation Playground (PBKDF2 / HKDF)
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Language: Go (stdlib only, CGO disabled, static build) — OWL suite
//
//	PBKDF2 (RFC 2898) and HKDF (RFC 5869) implemented from scratch
//	on crypto/hmac and the SHA-2 family. Derive keys, verify
//	password hashes in constant time, calibrate iteration cost,
//	and document the memory-hard KDFs (scrypt/Argon2id/bcrypt)
//	that live outside the standard library.
//
// ============================================================
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

func usage() {
	banner()
	sec := func(t string) { fmt.Println("  " + col(t, CY+B)) }
	sec("USAGE")
	fmt.Println("    " + APPNAME + " [flags]            (no flags → interactive TUI)")
	fmt.Println()
	sec("MODES")
	fmt.Println("    --pbkdf2            derive a key with PBKDF2 (needs --password)")
	fmt.Println("    --hkdf             derive output with HKDF (needs --ikm)")
	fmt.Println("    --verify STR       verify --password against a pbkdf2 storage string")
	fmt.Println("    --verify STR --wordlist FILE   audit the storage string against a wordlist")
	fmt.Println("    --benchmark        print a PBKDF2 iteration/time calibration table")
	fmt.Println()
	sec("PARAMETERS")
	fmt.Println("    --password STR     password / passphrase (PBKDF2, verify)")
	fmt.Println("    --ikm STR          input key material (HKDF)")
	fmt.Println("    --salt HEX         salt in hex (blank = random 16 bytes)")
	fmt.Println("    --info STR         context/info string (HKDF)")
	fmt.Println("    --hash NAME        PRF hash: sha256 (default) | sha512")
	fmt.Println("    --iter N           PBKDF2 iterations (default 200000)")
	fmt.Println("    --len N            output key length in bytes (default 32)")
	fmt.Println()
	sec("OUTPUT")
	fmt.Println("    --quiet            print only the derived value (hex) — scriptable")
	fmt.Println("    --no-color         disable ANSI colour")
	fmt.Println()
	sec("GENERAL")
	fmt.Println("    --demo  --selftest  --version  -h/--help")
	fmt.Println()
	sec("EXAMPLES")
	fmt.Println("    " + APPNAME + " --pbkdf2 --password hunter2 --iter 600000")
	fmt.Println("    " + APPNAME + " --pbkdf2 --password hunter2 --salt 0011223344556677 --quiet")
	fmt.Println("    " + APPNAME + " --hkdf --ikm master-secret --info \"tls key\" --len 48")
	fmt.Println("    " + APPNAME + " --verify 'pbkdf2_sha256$200000$...$...' --password hunter2")
	fmt.Println("    " + APPNAME + " --verify 'pbkdf2_sha256$200000$...$...' --wordlist rockyou.txt")
	fmt.Println("    " + APPNAME + " --benchmark")
	fmt.Println()
	rule()
}

func runDemo() {
	banner()
	header("Demo — PBKDF2 & HKDF with fixed inputs")
	salt, _ := hex.DecodeString("73616c74") // "salt"
	dk := pbkdf2([]byte("password"), []byte("salt"), 4096, 32, sha256.New)
	okMsg("PBKDF2-HMAC-SHA256  password/salt, c=4096, dkLen=32")
	fmt.Println("  " + col(hex.EncodeToString(dk), W))
	fmt.Println()
	ikm, _ := hex.DecodeString(strings.Repeat("0b", 22))
	hsalt, _ := hex.DecodeString("000102030405060708090a0b0c")
	hinfo, _ := hex.DecodeString("f0f1f2f3f4f5f6f7f8f9")
	prk := hkdfExtract(hsalt, ikm, sha256.New)
	okm, _ := hkdfExpand(prk, hinfo, 42, sha256.New)
	okMsg("HKDF-SHA256  RFC 5869 Test Case 1 (L=42)")
	fmt.Println("  " + col("PRK: "+hex.EncodeToString(prk), W))
	fmt.Println("  " + col("OKM: "+hex.EncodeToString(okm), W))
	_ = salt
	fmt.Println()
	info("Run --selftest to check these against the published RFC vectors.")
}

func main() {
	var (
		fP     = flag.Bool("pbkdf2", false, "")
		fH     = flag.Bool("hkdf", false, "")
		fVer   = flag.String("verify", "", "")
		fBench = flag.Bool("benchmark", false, "")
		fPw    = flag.String("password", "", "")
		fIkm   = flag.String("ikm", "", "")
		fSalt  = flag.String("salt", "", "")
		fInfo  = flag.String("info", "", "")
		fHash  = flag.String("hash", "sha256", "")
		fIter  = flag.Int("iter", 200000, "")
		fLen   = flag.Int("len", 32, "")
		fQuiet = flag.Bool("quiet", false, "")
		fNoCol = flag.Bool("no-color", false, "")
		fDemo  = flag.Bool("demo", false, "")
		fSelf  = flag.Bool("selftest", false, "")
		fVerN  = flag.Bool("version", false, "")
		fWL    = flag.String("wordlist", "", "")
	)
	flag.Usage = usage
	flag.Parse()
	flagWordlist = *fWL
	if *fNoCol {
		noColor = true
	}
	switch {
	case *fVerN:
		fmt.Printf("%s %s  (OWL suite — %s / %s)\n", APPNAME, VERSION, AUTHOR, WEBSITE)
		return
	case *fSelf:
		os.Exit(runSelfTest())
	case *fDemo:
		runDemo()
		return
	case *fBench:
		banner()
		header("PBKDF2 Cost Calibration")
		pw := []byte("benchmark-password")
		salt := randSalt(16)
		rows := [][]string{}
		for _, iter := range []int{10000, 50000, 100000, 200000, 400000, 800000} {
			start := time.Now()
			pbkdf2(pw, salt, iter, 32, sha256.New)
			rows = append(rows, []string{strconv.Itoa(iter), time.Since(start).Round(time.Microsecond).String()})
		}
		table([]string{"Iterations", "Time (SHA-256)"}, rows)
		return
	case *fVer != "":
		if flagWordlist != "" {
			os.Exit(runAudit(*fVer, flagWordlist))
		}
		ok, err := verifyStorage(*fVer, *fPw)
		if err != nil {
			errMsg(err.Error())
			os.Exit(2)
		}
		if ok {
			if !*fQuiet {
				okMsg("PASSWORD MATCH (constant-time compare)")
			}
			os.Exit(0)
		}
		if !*fQuiet {
			errMsg("password does NOT match")
		}
		os.Exit(1)
	case *fP:
		os.Exit(cliPBKDF2(*fPw, *fSalt, *fHash, *fIter, *fLen, *fQuiet))
	case *fH:
		os.Exit(cliHKDF(*fIkm, *fSalt, *fInfo, *fHash, *fLen, *fQuiet))
	default:
		interactive()
	}
}
