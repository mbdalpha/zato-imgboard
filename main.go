// zato is a single-board imageboard.
package main

import (
	"bufio"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int64) int64 {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		log.Fatalf("%s must be a whole number", k)
	}
	return n
}

func dataDir() string    { return env("ZATO_DATA", "data") }
func socketPath() string { return env("ZATO_SOCKET", filepath.Join(dataDir(), "scan.sock")) }

const pwIter = 600_000

func hashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	k, err := pbkdf2.Key(sha256.New, pw, salt, pwIter, 32)
	return hex.EncodeToString(salt) + ":" + hex.EncodeToString(k), err
}

func checkPassword(stored, pw string) bool {
	s, h, ok := strings.Cut(strings.TrimSpace(stored), ":")
	salt, e1 := hex.DecodeString(s)
	want, e2 := hex.DecodeString(h)
	if !ok || e1 != nil || e2 != nil || len(want) != 32 {
		return false
	}
	k, err := pbkdf2.Key(sha256.New, pw, salt, pwIter, 32)
	return err == nil && subtle.ConstantTimeCompare(k, want) == 1
}

func setPassword() error {
	fmt.Print("Admin password, 12+ characters (visible while typing): ")
	pw, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	pw = strings.TrimRight(pw, "\r\n")
	if len(pw) < 12 {
		return fmt.Errorf("password must be at least 12 characters")
	}
	h, err := hashPassword(pw)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir(), 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dataDir(), "admin.hash"), []byte(h+"\n"), 0o600)
}

func main() {
	var err error
	switch strings.Join(os.Args[1:], " ") {
	case "web":
		err = runWeb()
	case "scan":
		err = runScanner()
	case "set-password":
		err = setPassword()
	case "set-2fa":
		err = set2FA()
	default:
		err = fmt.Errorf("usage: zato web | scan | set-password | set-2fa")
	}
	if err != nil {
		log.Fatal(err)
	}
}
