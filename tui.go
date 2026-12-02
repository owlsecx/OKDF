package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Interactive menu
// ---------------------------------------------------------------------------

func menu(title string, items [][2]string) string {
	clear()
	banner()
	fmt.Println("  " + col("⬡  "+title, B+CY))
	fmt.Println()
	for i, it := range items {
		fmt.Println("  " + col(pad(fmt.Sprintf("[%d]", i+1), 4), CY+B) + "  " +
			col(pad(it[0], 26), W) + col("─ "+it[1], DIM))
	}
	fmt.Println()
	fmt.Println("  " + col(pad("[H]", 4), YLW+B) + "  " + col(pad("Help & Usage", 26), W) + col("─ How to use, every option, CLI flags & examples", DIM))
	fmt.Println("  " + col(pad("[0]", 4), R+B) + "  " + col(pad("Exit", 26), W) + col("─ Quit "+APPNAME, DIM))
	fmt.Println()
	rule()
	return prompt("Select option")
}

func interactive() {
	for {
		c := menu("Main Menu", [][2]string{
			{"PBKDF2 derive key", "RFC 2898, HMAC-SHA256/512"},
			{"HKDF extract+expand", "RFC 5869, derive keys from a secret"},
			{"Verify password", "check vs a pbkdf2 storage string"},
			{"Cost calibration", "iterations for a target time"},
			{"KDF reference", "scrypt / Argon2id / bcrypt params"},
		})
		switch strings.ToLower(c) {
		case "1":
			doPBKDF2()
		case "2":
			doHKDF()
		case "3":
			doVerify()
		case "4":
			doBenchmark()
		case "5":
			doNotes()
		case "h", "help", "?":
			tuiHelp()
		case "0", "00", "q", "exit", "":
			clear()
			okMsg("Goodbye — owlsec.org")
			return
		default:
			warnMsg("unknown selection")
			pause()
		}
	}
}
