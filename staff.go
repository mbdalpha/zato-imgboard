package main

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Staff log in on the public site. Jannies can see reports and lock posts, and
// nothing else: bans, image blocks, unlocking and deleting stay with the admin,
// who logs in as "admin", a name no janny can have.

const adminNick = "admin"

const staffHours = 8

type staffSession struct {
	nick string
	exp  time.Time
}

type janny struct {
	Nick   string
	Active bool
}

type logLine struct{ Date, Who, What string }

var nickRe = regexp.MustCompile(`^[a-z0-9_-]{2,20}$`)

func (s *store) jannies() ([]janny, error) {
	rows, err := s.db.Query("SELECT nick, active FROM jannies ORDER BY active DESC, nick")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []janny
	for rows.Next() {
		var j janny
		if err := rows.Scan(&j.Nick, &j.Active); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *store) staffLog() ([]logLine, error) {
	rows, err := s.db.Query("SELECT at, who, what FROM staff_log ORDER BY id DESC LIMIT 100")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []logLine
	for rows.Next() {
		var l logLine
		var at int64
		if err := rows.Scan(&at, &l.Who, &l.What); err != nil {
			return nil, err
		}
		l.Date = time.Unix(at, 0).UTC().Format("2006-01-02 15:04")
		out = append(out, l)
	}
	return out, rows.Err()
}

// note records what a member of staff did.
func (s *server) note(who, what string) {
	log.Printf("staff: %s %s", who, what)
	if _, err := s.st.db.Exec("INSERT INTO staff_log (at,who,what) VALUES (?,?,?)", time.Now().Unix(), who, what); err != nil {
		log.Print("staff log: ", err)
	}
}

// staffCookie is locked to https and this exact host when the site is public.
func (s *server) staffCookie(value string, age int) *http.Cookie {
	c := &http.Cookie{Name: "zato_staff", Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: age}
	if s.proxy != "" {
		c.Name, c.Secure = "__Host-zato_staff", true
	}
	return c
}

// staff returns the nickname of the janny making the request, or "".
func (s *server) staff(r *http.Request) string {
	c, err := r.Cookie(s.staffCookie("", 0).Name)
	if err != nil {
		return ""
	}
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	if v, ok := s.staffSess[c.Value]; ok && time.Now().Before(v.exp) {
		return v.nick
	}
	return ""
}

func (s *server) staffPage(w http.ResponseWriter, r *http.Request) {
	nick := s.staff(r)
	if nick == "" {
		s.render(w, 401, "stafflogin", nil)
		return
	}
	if nick == adminNick {
		http.Redirect(w, r, "/staff/admin", http.StatusSeeOther)
		return
	}
	reported, err := s.list(`WHERE approved=1 AND id IN (SELECT post_id FROM reports)
		AND (thread_id IS NULL OR thread_id IN (SELECT id FROM posts WHERE approved=1)) ORDER BY id`)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, 200, "staff", map[string]any{"Nick": nick, "Reported": reported, "Staff": true})
}

// adminOnly lets only the admin's own login at /staff through.
func (s *server) adminOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.staff(r) != adminNick {
			s.msg(w, 403, "admin only")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		h(w, r)
	}
}

func (s *server) staffLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if !s.addr(r).IsValid() {
		s.msg(w, 403, "logging in is off because the server can't tell visitors apart")
		return
	}
	if !s.lim.ok("staff"+s.ip(r), 5, time.Minute) {
		s.msg(w, 429, "too many attempts, wait a minute")
		return
	}
	nick := strings.ToLower(strings.TrimSpace(r.PostFormValue("nick")))
	var token string
	var err error
	if nick == adminNick {
		token = s.adminEnter(r.PostFormValue("password"), r.PostFormValue("code"))
	} else {
		token, err = s.staffEnter(nick, strings.TrimSpace(r.PostFormValue("password")), r.PostFormValue("code"))
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	if token == "" {
		log.Print("failed staff login")
		s.msg(w, 403, "wrong name, password or code")
		return
	}
	s.note(nick, "logged in")
	http.SetCookie(w, s.staffCookie(token, staffHours*3600))
	http.Redirect(w, r, "/staff", http.StatusSeeOther)
}

// adminEnter is refused until 2FA is set up. The limit covers all addresses
// together: it stops codes being guessed from many places and keeps the slow
// password hash cheap. Someone can use it up, but the localhost page still works.
func (s *server) adminEnter(pw, code string) string {
	if s.totp == nil || !s.fixed.ok("publicadmin", 20, 10*time.Minute) || !s.adminOK(pw, code) {
		return ""
	}
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	return s.newStaffSession(adminNick)
}

// staffEnter checks a login and starts a session. It holds sessMu throughout, so
// a login can't slip in while the admin is switching that account off.
func (s *server) staffEnter(nick, pw, code string) (string, error) {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	var pass string
	var secret []byte
	var last int64
	rows, err := s.st.db.Query("SELECT pass, totp, last_step FROM jannies WHERE nick=? AND active=1", nick)
	if err != nil {
		return "", err
	}
	if rows.Next() {
		err = rows.Scan(&pass, &secret, &last)
	}
	if err = errors.Join(err, rows.Err(), rows.Close()); err != nil {
		return "", err
	}
	if !hmac.Equal([]byte(pass), []byte(s.jannyPass(nick, pw))) {
		return "", nil
	}
	// Counted only once the password is right, so strangers can't lock a janny out.
	if !s.fixed.ok("code"+nick, 10, 10*time.Minute) {
		return "", nil
	}
	step := totpStep(secret, code, time.Now(), last)
	if step == 0 {
		return "", nil
	}
	if _, err := s.st.db.Exec("UPDATE jannies SET last_step=? WHERE nick=?", step, nick); err != nil {
		return "", err
	}
	return s.newStaffSession(nick), nil
}

func (s *server) newStaffSession(nick string) string { // callers hold sessMu
	for t, v := range s.staffSess {
		if time.Now().After(v.exp) {
			delete(s.staffSess, t)
		}
	}
	b := make([]byte, 32)
	rand.Read(b)
	t := hex.EncodeToString(b)
	s.staffSess[t] = staffSession{nick, time.Now().Add(staffHours * time.Hour)}
	return t
}

// jannyPass is a fast hash on purpose: the passwords are 128 random bits, so they
// can't be guessed, and a slow one would let strangers tie up the CPU.
func (s *server) jannyPass(nick, pw string) string {
	return hex.EncodeToString(s.mac("janny", nick+"\x00"+pw))
}

func (s *server) staffLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(s.staffCookie("", 0).Name); err == nil {
		s.sessMu.Lock()
		delete(s.staffSess, c.Value)
		s.sessMu.Unlock()
	}
	http.SetCookie(w, s.staffCookie("", -1))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *server) staffLock(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	nick := s.staff(r)
	if nick == "" {
		s.msg(w, 403, "log in first")
		return
	}
	if !s.fixed.ok("lock"+nick, 30, 10*time.Minute) { // limits what a stolen login can hide
		s.msg(w, 429, "that's a lot of locks, wait a few minutes")
		return
	}
	s.postMu.Lock()
	defer s.postMu.Unlock()
	p, err := s.st.one(pathID(r))
	if err != nil {
		s.fail(w, err)
		return
	}
	if ok, err := s.visible(p); err != nil {
		s.fail(w, err)
		return
	} else if !ok {
		s.msg(w, 404, "post not found, it may already be locked")
		return
	}
	if err := s.st.lock(p.ID, map[bool]string{true: "locked by ", false: "locked by janny "}[nick == adminNick]+nick); err != nil {
		s.fail(w, err)
		return
	}
	s.note(nick, fmt.Sprintf("locked No.%d", p.ID))
	to := "/"
	if r.PostFormValue("from") == "staff" {
		to = "/staff"
	} else if p.Thread != 0 {
		to = "/thread/" + strconv.FormatInt(p.Thread, 10)
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// ---- managing jannies, on the admin page only ----

func (s *server) dropStaff(nick string) { // callers hold sessMu
	for t, v := range s.staffSess {
		if v.nick == nick {
			delete(s.staffSess, t)
		}
	}
}

// jannyLogin makes a new account, or a new login for an old one. The password
// and 2FA key are shown on this one page and can't be looked up again.
func (s *server) jannyLogin(w http.ResponseWriter, r *http.Request) {
	nick := strings.ToLower(strings.TrimSpace(r.PostFormValue("nick")))
	if !nickRe.MatchString(nick) || nick == adminNick {
		s.msg(w, 400, "names are 2 to 20 letters, numbers, - or _, and not \"admin\"")
		return
	}
	pw := strings.ToLower(rand.Text()) // 26 characters, at least 128 bits
	secret := make([]byte, 20)
	rand.Read(secret)

	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	q, what := "INSERT OR IGNORE INTO jannies (pass,totp,nick) VALUES (?,?,?)", "added janny "
	if r.PostFormValue("again") != "" {
		q, what = "UPDATE jannies SET pass=?, totp=?, last_step=0, active=1 WHERE nick=?", "made a new login for janny "
	}
	res, err := s.st.db.Exec(q, s.jannyPass(nick, pw), secret, nick)
	if err != nil {
		s.fail(w, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		s.msg(w, 409, "that name is taken, or doesn't exist")
		return
	}
	s.dropStaff(nick)
	s.note("admin", what+nick)
	s.render(w, 200, "newjanny", map[string]any{"Nick": nick, "Password": pw, "Key": base32.StdEncoding.EncodeToString(secret)})
}

func (s *server) jannyOff(w http.ResponseWriter, r *http.Request) {
	nick := r.PostFormValue("nick")
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	s.dropStaff(nick)
	res, err := s.st.db.Exec("UPDATE jannies SET active=0 WHERE nick=?", nick)
	if err != nil {
		s.fail(w, err)
		return
	}
	if n, _ := res.RowsAffected(); n > 0 {
		s.note("admin", "switched off janny "+nick)
	}
	http.Redirect(w, r, "/staff/admin", http.StatusSeeOther)
}
