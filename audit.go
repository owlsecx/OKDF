package main

// audit.go — offline wordlist audit against a PBKDF2 storage string. Reuses the
// same constant-time verifier as --verify. Authorized testing only: run it only
// against hashes you own or are permitted to assess.

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"
)

// flagWordlist holds the --wordlist path (used together with --verify).
var flagWordlist string

// runAudit tries every candidate in wordlist against the pbkdf2 storage string,
// reporting the matching password if one is found. Returns a process exit code:
// 0 = found, 1 = exhausted with no match, 2 = error.
func runAudit(stored, wordlist string) int {
	// Validate the storage string once (format check) before opening the list.
	if _, err := verifyStorage(stored, ""); err != nil {
		errMsg(err.Error())
		return 2
	}
	f, err := os.Open(wordlist)
	if err != nil {
		errMsg(err.Error())
		return 2
	}
	defer f.Close()
	banner()
	header("PBKDF2 Wordlist Audit")
	info("storage: " + stored)
	fmt.Println()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	tried := 0
	start := time.Now()
	for sc.Scan() {
		cand := strings.TrimRight(sc.Text(), "\r\n")
		if cand == "" {
			continue
		}
		tried++
		ok, err := verifyStorage(stored, cand)
		if err != nil {
			errMsg(err.Error())
			return 2
		}
		if ok {
			el := time.Since(start).Round(time.Millisecond)
			okMsg(fmt.Sprintf("PASSWORD FOUND after %d guess(es) in %s", tried, el))
			fmt.Println("  " + col("password: "+cand, GRN+B))
			return 0
		}
	}
	if err := sc.Err(); err != nil {
		errMsg(err.Error())
		return 2
	}
	el := time.Since(start).Round(time.Millisecond)
	warnMsg(fmt.Sprintf("no match in %d candidate(s) (%s) — password not in this list.", tried, el))
	return 1
}
