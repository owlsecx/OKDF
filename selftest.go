package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Self-test — checks the KDF engines against published RFC vectors.
// ---------------------------------------------------------------------------

func runSelfTest() int {
	banner()
	header("Self-Test — RFC known-answer vectors")
	pass, fail := 0, 0
	check := func(name string, got, want string) {
		if got == want {
			pass++
			fmt.Println("  " + col("[✔] ", GRN) + col(name, W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R) + col(name, W))
			fmt.Println("        got  " + col(got, GY))
			fmt.Println("        want " + col(want, GY))
		}
	}
	hx := func(b []byte) string { return hex.EncodeToString(b) }

	// PBKDF2-HMAC-SHA256 (RFC 7914 §11 reference vectors).
	check("PBKDF2-SHA256 c=1  dkLen=32",
		hx(pbkdf2([]byte("password"), []byte("salt"), 1, 32, sha256.New)),
		"120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
	check("PBKDF2-SHA256 c=2  dkLen=32",
		hx(pbkdf2([]byte("password"), []byte("salt"), 2, 32, sha256.New)),
		"ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")
	check("PBKDF2-SHA256 c=4096 dkLen=32",
		hx(pbkdf2([]byte("password"), []byte("salt"), 4096, 32, sha256.New)),
		"c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
	check("PBKDF2-SHA256 c=4096 dkLen=40 (passwordPASSWORDpassword)",
		hx(pbkdf2([]byte("passwordPASSWORDpassword"), []byte("saltSALTsaltSALTsaltSALTsaltSALTsalt"), 4096, 40, sha256.New)),
		"348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9")

	// HKDF-SHA256 (RFC 5869 Test Case 1).
	ikm, _ := hex.DecodeString(strings.Repeat("0b", 22))
	salt, _ := hex.DecodeString("000102030405060708090a0b0c")
	hinfo, _ := hex.DecodeString("f0f1f2f3f4f5f6f7f8f9")
	prk := hkdfExtract(salt, ikm, sha256.New)
	check("HKDF-SHA256 RFC5869 TC1 PRK",
		hx(prk),
		"077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
	okm, _ := hkdfExpand(prk, hinfo, 42, sha256.New)
	check("HKDF-SHA256 RFC5869 TC1 OKM (L=42)",
		hx(okm),
		"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

	// HKDF-SHA256 Test Case 3 (zero-length salt & info).
	ikm3, _ := hex.DecodeString(strings.Repeat("0b", 22))
	prk3 := hkdfExtract(nil, ikm3, sha256.New)
	check("HKDF-SHA256 RFC5869 TC3 PRK (empty salt)",
		hx(prk3),
		"19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
	okm3, _ := hkdfExpand(prk3, nil, 42, sha256.New)
	check("HKDF-SHA256 RFC5869 TC3 OKM (empty info, L=42)",
		hx(okm3),
		"8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")

	// Round-trip: storage string → verify.
	ss := storageString("SHA-256", 1000, []byte("0123456789abcdef"), pbkdf2([]byte("hunter2"), []byte("0123456789abcdef"), 1000, 32, sha256.New))
	if ok, _ := verifyStorage(ss, "hunter2"); ok {
		pass++
		fmt.Println("  " + col("[✔] ", GRN) + col("storage round-trip: correct password accepted", W))
	} else {
		fail++
		fmt.Println("  " + col("[✘] ", R) + col("storage round-trip (accept)", W))
	}
	if ok, _ := verifyStorage(ss, "wrong"); !ok {
		pass++
		fmt.Println("  " + col("[✔] ", GRN) + col("storage round-trip: wrong password rejected", W))
	} else {
		fail++
		fmt.Println("  " + col("[✘] ", R) + col("storage round-trip (reject)", W))
	}

	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("all %d self-tests passed", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d FAILED", pass, fail))
	return 1
}
