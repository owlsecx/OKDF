package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OKDF is a key-derivation playground. It runs PBKDF2 (RFC 2898) to stretch a password into a key, and HKDF (RFC 5869) to derive one or more keys from an existing high-entropy secret. It can also verify a password against a stored pbkdf2 hash in constant time, and calibrate how many iterations your hardware needs for a target derivation time.",
	"PBKDF2 and HKDF are implemented from scratch on the Go standard library (crypto/hmac + SHA-2). The memory-hard KDFs (scrypt, Argon2id, bcrypt) are not in the standard library, so OKDF documents their recommended parameters instead of running them.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Each option asks for its inputs; press Enter to accept the default shown in brackets. [H] opens this help, [0] or q quits.",
	"Salts are entered as hex; leave blank for a random 16-byte salt. Everything also works from the command line (see page 2) for scripting.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "PBKDF2 derive key: enter a password, salt, PRF hash (sha256/sha512), iterations and key length. Prints the key in hex and base64, plus a portable storage string (pbkdf2_sha256$iter$salt$key)."},
	{"2", "HKDF extract+expand: enter input key material, salt, hash, a context/info string and the output length. Use this to derive keys from an already-random secret, NOT from a password."},
	{"3", "Verify password: paste a pbkdf2 storage string and a password; says whether they match (constant-time compare)."},
	{"4", "Cost calibration: enter a target time in ms; shows the derivation time for several iteration counts so you can pick a safe one for your hardware."},
	{"5", "KDF reference: recommended parameters for PBKDF2, HKDF, scrypt, Argon2id and bcrypt, and why only the first two are built in."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "OWASP (2023) recommends at least 600,000 iterations for PBKDF2-HMAC-SHA256. Use [4] to find the count that fits your latency budget."},
	{"*", "PBKDF2 is for passwords (low entropy); HKDF is for splitting one strong secret into several keys. Do not swap them."},
	{"*", "For brand-new systems prefer a memory-hard KDF (Argon2id or scrypt). Option [5] lists their parameters; OKDF shows them rather than running them to stay stdlib-only."},
	{"*", "--quiet on the CLI prints just the derived hex, handy in scripts: KEY=$(OKDF --pbkdf2 --password \"$PW\" --salt \"$S\" --quiet)."},
}

func owlHelpCLI() { usage() }
