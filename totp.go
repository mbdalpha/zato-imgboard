package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Standard authenticator-app codes (RFC 6238: SHA-1, 6 digits, 30 seconds).

func totpCode(secret []byte, step int64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(step))
	h := hmac.New(sha1.New, secret)
	h.Write(b[:])
	s := h.Sum(nil)
	o := s[len(s)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[o:])&0x7fffffff)%1_000_000)
}

// totpStep returns the time step a code belongs to, allowing 30 seconds of
// clock drift either way, or 0 if it is wrong or not newer than last.
func totpStep(secret []byte, code string, now time.Time, last int64) int64 {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	t, found := now.Unix()/30, int64(0)
	for step := t - 1; step <= t+1; step++ {
		if subtle.ConstantTimeCompare([]byte(totpCode(secret, step)), []byte(code)) == 1 && step > last {
			found = step
		}
	}
	return found
}

func totpPath() string { return filepath.Join(dataDir(), "admin.totp") }

// loadTOTP returns nil if two-factor login has not been set up.
func loadTOTP() ([]byte, error) {
	b, err := os.ReadFile(totpPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s, err := base32.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(s) < 20 {
		return nil, errors.New("admin.totp is damaged; run `zato set-2fa` again")
	}
	return s, nil
}

func set2FA() error {
	secret := make([]byte, 20)
	rand.Read(secret)
	text := base32.StdEncoding.EncodeToString(secret)
	fmt.Printf("Add this to your authenticator app as a time-based code. Keep it private.\n\n  key: %s\n  or:  otpauth://totp/zato.love:admin?secret=%s&issuer=zato.love\n\n", text, text)
	in := bufio.NewReader(os.Stdin)
	for range 3 {
		fmt.Print("Code the app shows now: ")
		code, err := in.ReadString('\n')
		if totpStep(secret, code, time.Now(), 0) != 0 {
			if err := os.WriteFile(totpPath(), []byte(text+"\n"), 0o600); err != nil {
				return err
			}
			fmt.Println("Two-factor login is on. Restart the board to use it.")
			return nil
		}
		if err != nil {
			break
		}
		fmt.Println("That code is wrong.")
	}
	return errors.New("nothing changed")
}
