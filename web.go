package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dchest/captcha"
)

//go:embed templates/*.html static/*
var assets embed.FS

type server struct {
	st      *store
	f       *filter
	ips     *ipList
	secret  []byte
	tpl     *template.Template
	logo    string
	scan    *http.Client
	scanSem chan struct{}
	postMu  sync.Mutex
	lim     limiter // keys made from visitor addresses
	fixed   limiter // a few fixed keys, so visitors can't push them out of lim
	uploads chan struct{}
	proxy   string // "" direct, "1" own reverse proxy, "cloudflare" Cloudflare Tunnel
	gate    *gate
	approve bool // also hold links and listed words for a human
	refuse  float32
	maxDisk int64
	pwHash  string
	totp    []byte // nil until set-2fa has been run
	adminAt string
	sessMu  sync.Mutex
	sess    map[string]time.Time
	// jannies, kept apart so their cookie can never open the admin page
	staffSess map[string]staffSession
}

const limiterMax = 50_000

// limiter allows n events per window per key.
type limiter struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

func (l *limiter) ok(key string, n int, window time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.m == nil {
		l.m = map[string][]time.Time{}
	}
	if len(l.m) >= limiterMax {
		for k, v := range l.m {
			if len(v) == 0 || now.Sub(v[len(v)-1]) > time.Hour {
				delete(l.m, k)
			}
		}
		// Still a flood: forget random entries, never refuse everybody.
		for k := range l.m {
			if len(l.m) <= limiterMax*4/5 {
				break
			}
			delete(l.m, k)
		}
	}
	keep := l.m[key][:0]
	for _, t := range l.m[key] {
		if now.Sub(t) < window {
			keep = append(keep, t)
		}
	}
	if len(keep) >= n {
		l.m[key] = keep
		return false
	}
	l.m[key] = append(keep, now)
	return true
}

func (s *server) mac(kind, v string) []byte {
	h := hmac.New(sha256.New, s.secret)
	h.Write([]byte(kind + "\x00" + v))
	return h.Sum(nil)
}

// addr is the client address. It is only used in memory, never stored or logged.
func (s *server) addr(r *http.Request) netip.Addr {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	switch s.proxy {
	case "cloudflare": // Cloudflare always sets this itself
		host = r.Header.Get("CF-Connecting-IP")
	case "1": // the last entry is the one our own proxy added
		x := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		host = strings.TrimSpace(x[len(x)-1])
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	a = a.Unmap().WithZone("")
	if s.proxy != "" && (a.IsLoopback() || a.IsPrivate()) {
		return netip.Addr{} // the proxy is passing its own address, not the visitor's
	}
	return a
}

// ip returns a keyed hash of the client address.
func (s *server) ip(r *http.Request) string {
	a := s.addr(r)
	if !a.IsValid() {
		return "unknown"
	}
	if a.Is6() {
		p, _ := a.Prefix(64)
		a = p.Addr()
	}
	return hex.EncodeToString(s.mac("ip", a.String())[:12])
}

// network is like ip but groups an IPv6 /48, which one person can easily hold.
func (s *server) network(r *http.Request) string {
	a := s.addr(r)
	if !a.Is6() {
		return s.ip(r)
	}
	p, _ := a.Prefix(48)
	return hex.EncodeToString(s.mac("net", p.Addr().String())[:12])
}

// trustKey ties image trust to a browser as well as an address, so people behind
// one shared address don't share it. A new browser gets its cookie here.
func (s *server) trustKey(w http.ResponseWriter, r *http.Request, ip string) string {
	ck := &http.Cookie{Name: "zato_poster", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 30 * 86400}
	if s.proxy != "" {
		ck.Name, ck.Secure = "__Host-zato_poster", true
	}
	if c, err := r.Cookie(ck.Name); err == nil && len(c.Value) == 26 {
		ck.Value = c.Value
	} else {
		ck.Value = rand.Text()
	}
	http.SetCookie(w, ck)
	return hex.EncodeToString(s.mac("trust", ip+"\x00"+ck.Value)[:12])
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("X-Robots-Tag", "noindex, noarchive")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// ---- rendering ----

var quoteRe = regexp.MustCompile(`&gt;&gt;(\d{1,12})`)
var rawQuoteRe = regexp.MustCompile(`>>(\d{1,12})`)

// markup escapes first and only then adds its own tags.
func markup(body string) template.HTML {
	lines := strings.Split(template.HTMLEscapeString(body), "\n")
	for i, l := range lines {
		green := strings.HasPrefix(l, "&gt;") && !strings.HasPrefix(l, "&gt;&gt;")
		l = quoteRe.ReplaceAllString(l, `<a class="q" href="/post/$1">&gt;&gt;$1</a>`)
		if green {
			l = `<span class="green">` + l + `</span>`
		}
		lines[i] = l
	}
	return template.HTML(strings.Join(lines, "<br>"))
}

type view struct {
	post
	HTML    template.HTML
	Date    string
	Replies []string // ids quoting this one
	OP      bool
	Staff   bool // show the lock button
}

type threadView struct {
	OP      view
	Posts   []view
	Omitted int64
	Count   int64
}

func toView(p post) view {
	return view{post: p, HTML: markup(p.Body), Date: time.Unix(p.Created, 0).UTC().Format("2006-01-02 15:04"), OP: p.Thread == 0}
}

func (s *server) thread(op post, last int, staff bool) (threadView, error) {
	n, err := s.st.num("SELECT COUNT(*) FROM posts WHERE thread_id=? AND approved=1", op.ID)
	if err != nil {
		return threadView{}, err
	}
	ps, err := s.st.query("WHERE id IN (SELECT id FROM posts WHERE thread_id=? AND approved=1 ORDER BY id DESC LIMIT ?) ORDER BY id", op.ID, last)
	if err != nil {
		return threadView{}, err
	}
	t := threadView{OP: toView(op), Count: n, Omitted: n - int64(len(ps))}
	t.OP.Staff = staff
	back := map[string][]string{}
	for _, p := range ps {
		seen := map[string]bool{}
		for _, m := range rawQuoteRe.FindAllStringSubmatch(p.Body, -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				back[m[1]] = append(back[m[1]], strconv.FormatInt(p.ID, 10))
			}
		}
	}
	t.OP.Replies = back[strconv.FormatInt(op.ID, 10)]
	for _, p := range ps {
		v := toView(p)
		v.Staff = staff
		v.Replies = back[strconv.FormatInt(p.ID, 10)]
		t.Posts = append(t.Posts, v)
	}
	return t, nil
}

func (s *server) render(w http.ResponseWriter, code int, name string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["Logo"] = s.logo
	data["Approve"] = s.approve
	data["Cloudflare"] = s.proxy == "cloudflare"
	var b bytes.Buffer
	if err := s.tpl.ExecuteTemplate(&b, name, data); err != nil {
		log.Print("template: ", err)
		http.Error(w, "server error", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// no-transform stops Cloudflare swapping the footer email for a script, which our pages don't run.
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.WriteHeader(code)
	b.WriteTo(w)
}

func (s *server) msg(w http.ResponseWriter, code int, text string) {
	s.render(w, code, "msg", map[string]any{"Text": text, "OK": code < 400})
}

func (s *server) fail(w http.ResponseWriter, err error) {
	log.Print("error: ", err)
	s.msg(w, 500, "something broke on our side")
}

func pathID(r *http.Request) int64 {
	n, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return n
}

// ---- public pages ----

func (s *server) index(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	page = min(max(page, 1), maxThreads/10)
	ops, err := s.st.query("WHERE thread_id IS NULL AND approved=1 ORDER BY bumped_at DESC, id DESC LIMIT 10 OFFSET ?", (page-1)*10)
	if err != nil {
		s.fail(w, err)
		return
	}
	staff := s.staff(r) != ""
	var ts []threadView
	for _, op := range ops {
		t, err := s.thread(op, 3, staff)
		if err != nil {
			s.fail(w, err)
			return
		}
		ts = append(ts, t)
	}
	n, err := s.st.num("SELECT COUNT(*) FROM posts WHERE thread_id IS NULL AND approved=1")
	if err != nil {
		s.fail(w, err)
		return
	}
	d := map[string]any{"Threads": ts, "Captcha": captcha.New(), "Thread": int64(0), "Staff": staff}
	if page > 1 {
		d["Prev"] = page - 1
	}
	if int64(page*10) < n && page < maxThreads/10 {
		d["Next"] = page + 1
	}
	s.render(w, 200, "index", d)
}

func (s *server) catalog(w http.ResponseWriter, r *http.Request) {
	ops, err := s.st.query("WHERE thread_id IS NULL AND approved=1 ORDER BY bumped_at DESC, id DESC")
	if err != nil {
		s.fail(w, err)
		return
	}
	var ts []threadView
	for _, op := range ops {
		n, err := s.st.num("SELECT COUNT(*) FROM posts WHERE thread_id=? AND approved=1", op.ID)
		if err != nil {
			s.fail(w, err)
			return
		}
		ts = append(ts, threadView{OP: toView(op), Count: n})
	}
	s.render(w, 200, "catalog", map[string]any{"Threads": ts})
}

func (s *server) liveThread(id int64) (*post, error) {
	p, err := s.st.one(id)
	if err != nil || p == nil || !p.Approved || p.Thread != 0 {
		return nil, err
	}
	return p, nil
}

func (s *server) showThread(w http.ResponseWriter, r *http.Request) {
	op, err := s.liveThread(pathID(r))
	if err != nil {
		s.fail(w, err)
		return
	}
	if op == nil {
		s.msg(w, 404, "thread not found")
		return
	}
	staff := s.staff(r) != ""
	t, err := s.thread(*op, replyLimit, staff)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, 200, "thread", map[string]any{"T": t, "Captcha": captcha.New(), "Thread": op.ID, "Staff": staff})
}

// visible returns a post only if it and its thread are both live.
func (s *server) visible(p *post) (bool, error) {
	if p == nil || !p.Approved {
		return false, nil
	}
	if p.Thread == 0 {
		return true, nil
	}
	op, err := s.liveThread(p.Thread)
	return op != nil, err
}

func (s *server) jump(w http.ResponseWriter, r *http.Request) {
	p, err := s.st.one(pathID(r))
	if err != nil {
		s.fail(w, err)
		return
	}
	if ok, _ := s.visible(p); !ok {
		s.msg(w, 404, "post not found")
		return
	}
	t := p.Thread
	if t == 0 {
		t = p.ID
	}
	http.Redirect(w, r, "/thread/"+strconv.FormatInt(t, 10)+"#p"+strconv.FormatInt(p.ID, 10), http.StatusSeeOther)
}

var fileRe = regexp.MustCompile(`^([0-9a-f]{32})s?\.jpg$`)

func (s *server) image(all bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		m := fileRe.FindStringSubmatch(r.PathValue("file"))
		if m == nil {
			http.NotFound(w, r)
			return
		}
		ps, err := s.st.query("WHERE file=?", m[1])
		if err != nil || len(ps) == 0 {
			http.NotFound(w, r)
			return
		}
		if ps[0].Locked { // staff included: nobody should be opening these again
			http.NotFound(w, r)
			return
		}
		if ok, _ := s.visible(&ps[0]); !ok && !all {
			http.NotFound(w, r)
			return
		}
		b, err := os.ReadFile(filepath.Join(s.st.img, m[0]))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		if !all { // short, so a removed image doesn't linger in caches
			w.Header().Set("Cache-Control", "public, max-age=300")
		}
		w.Write(b)
	}
}

func (s *server) captchaImg(w http.ResponseWriter, r *http.Request) {
	if !s.lim.ok("cap"+s.ip(r), 40, time.Minute) {
		http.Error(w, "slow down", 429)
		return
	}
	var b bytes.Buffer
	if err := captcha.WriteImage(&b, r.PathValue("id"), 200, 60); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	b.WriteTo(w)
}

// ---- posting ----

func tidy(v string, runes, lines int) (string, error) {
	if !utf8.ValidString(v) {
		return "", errors.New("that text is not valid UTF-8")
	}
	v = strings.Map(func(r rune) rune {
		if r == '\n' && lines > 1 {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, strings.ReplaceAll(v, "\r\n", "\n"))
	v = strings.TrimSpace(v)
	if utf8.RuneCountInString(v) > runes || strings.Count(v, "\n") >= lines {
		return "", errors.New("that text is too long")
	}
	marks := 0 // stacked combining marks ("zalgo") spill over other posts
	for _, r := range v {
		if unicode.Is(unicode.Mn, r) {
			if marks++; marks > 4 {
				return "", errors.New("too many stacked accents")
			}
		} else {
			marks = 0
		}
	}
	return v, nil
}

func (s *server) scanImage(ctx context.Context, data []byte) (*scanResult, error) {
	busy := errors.New("the image checker is unavailable, so images can't be posted right now")
	select {
	case s.scanSem <- struct{}{}:
		defer func() { <-s.scanSem }()
	default:
		return nil, busy
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", "http://scanner/scan", bytes.NewReader(data))
	resp, err := s.scan.Do(req)
	if err != nil {
		log.Print("scanner: ", err)
		return nil, busy
	}
	defer resp.Body.Close()
	var res scanResult
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&res) != nil {
		return nil, busy
	}
	if res.Error != "" {
		return nil, errors.New(res.Error)
	}
	if len(res.Image) == 0 || len(res.Thumb) == 0 || len(res.Prints) == 0 {
		return nil, busy
	}
	return &res, nil
}

const (
	threadsHourly = 10 // each new thread can push an old one off the board
)

// A trusted poster's image still waits if the model is this suspicious.
var unsure float32 = 0.20

func (s *server) submit(w http.ResponseWriter, r *http.Request) {
	if !s.addr(r).IsValid() { // sharing one identity would share bans and trust
		log.Print("no visitor address on a post: check ZATO_BEHIND_PROXY and the proxy")
		s.msg(w, 403, "posting is off because the server can't tell visitors apart")
		return
	}
	ip := s.ip(r)
	if ban, err := s.st.banned(ip); err != nil {
		s.fail(w, err)
		return
	} else if ban {
		s.msg(w, 403, "you are banned from posting")
		return
	}
	if !s.lim.ok("try"+ip, 10, time.Minute) {
		s.msg(w, 429, "too many attempts, wait a minute")
		return
	}
	select {
	case s.uploads <- struct{}{}:
		defer func() { <-s.uploads }()
	default:
		s.msg(w, 503, "busy, try again in a moment")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload+64<<10)
	if err := r.ParseMultipartForm(64 << 10); err != nil { // bigger files wait on disk, not in memory
		s.msg(w, 413, "upload rejected: images can be 4 MB at most")
		return
	}
	defer r.MultipartForm.RemoveAll()
	if r.PostFormValue("website") != "" { // hidden field only bots fill in
		s.msg(w, 400, "post refused")
		return
	}
	p := &post{IP: ip, Created: time.Now().Unix()}
	var err error
	bad := func(e error) bool {
		if e != nil {
			s.msg(w, 400, e.Error())
		}
		return e != nil
	}
	name, err := tidy(r.PostFormValue("name"), 60, 1)
	if bad(err) {
		return
	}
	if p.Subject, err = tidy(r.PostFormValue("subject"), 80, 1); bad(err) {
		return
	}
	if p.Body, err = tidy(r.PostFormValue("body"), 2000, 60); bad(err) {
		return
	}
	p.Sage = strings.Contains(strings.ToLower(r.PostFormValue("options")), "sage")
	pub, trip, _ := strings.Cut(name, "#")
	pub = strings.Map(func(r rune) rune { // "bob !!code" as a name would fake a tripcode
		if strings.ContainsRune("!\u01c3\u203c\u2048\u2049\u2755\u2757\ufe15\ufe57\uff01", r) {
			return -1
		}
		return r
	}, pub)
	if p.Name = strings.TrimSpace(pub); p.Name == "" {
		p.Name = "Anonymous"
	}
	// Both kinds are keyed with secret.key, so nobody can crack them offline.
	if pw, secure := strings.CutPrefix(trip, "#"); secure && pw != "" {
		p.Trip = "!!" + base64.RawURLEncoding.EncodeToString(s.mac("securetrip", pw))[:16]
	} else if !secure && trip != "" {
		p.Trip = "!" + base64.RawURLEncoding.EncodeToString(s.mac("trip", trip))[:10]
	}

	if t := r.PostFormValue("thread"); t != "" && t != "0" {
		id, _ := strconv.ParseInt(t, 10, 64)
		op, err := s.liveThread(id)
		if err != nil {
			s.fail(w, err)
			return
		}
		if op == nil {
			s.msg(w, 404, "thread not found")
			return
		}
		n, err := s.st.num("SELECT COUNT(*) FROM posts WHERE thread_id=?", id)
		if err != nil {
			s.fail(w, err)
			return
		}
		if n >= replyLimit {
			s.msg(w, 403, "this thread is full")
			return
		}
		p.Thread = id
	}

	v, why := s.f.check(p.Name + "\n" + p.Subject + "\n" + p.Body)
	if v == refuse {
		log.Printf("refused post from %s: %s", ip, why)
		s.msg(w, 403, "post refused: "+why)
		return
	}
	p.Approved, p.Why = v == allow || !s.approve, why

	hasImage := false
	if fh := r.MultipartForm.File["image"]; len(fh) > 0 && fh[0].Size > 0 {
		if hasImage = true; fh[0].Size > maxUpload {
			s.msg(w, 413, "images can be 4 MB at most")
			return
		}
	}
	if !hasImage && p.Body == "" {
		s.msg(w, 400, "write something first")
		return
	}
	if hasImage && s.ips.has(s.addr(r)) {
		s.msg(w, 403, "images can't be posted from VPNs, Tor, servers or addresses known for spam. text is fine")
		return
	}
	if p.Thread == 0 {
		err = effort(p.Subject+"\n"+p.Body, 8)
	} else if !hasImage {
		err = effort(p.Body, 8)
	} else {
		err = effort(p.Body, 0)
	}
	if bad(err) {
		return
	}
	if p.Body != "" && !hasImage {
		if again, err := s.st.repeated(p.Body); err != nil {
			s.fail(w, err)
			return
		} else if again {
			s.msg(w, 400, "someone already posted exactly that today")
			return
		}
	}
	// Checked after the text, so a refused text doesn't use up the captcha.
	if !captcha.VerifyString(r.PostFormValue("captcha_id"), strings.TrimSpace(r.PostFormValue("captcha"))) {
		s.msg(w, 400, "wrong or expired captcha")
		return
	}
	// After the captcha, so junk requests can't use up everyone's share.
	if !s.fixed.ok("all", 60, time.Minute) {
		s.msg(w, 429, "the board is very busy, wait a minute")
		return
	}
	if hasImage {
		if n, err := s.st.num("SELECT COUNT(*) FROM posts WHERE approved=0 AND locked=0 AND file<>'' AND ip_hash=?", ip); err != nil {
			s.fail(w, err)
			return
		} else if n >= pendingEach {
			s.msg(w, 429, "you already have 3 images waiting for approval")
			return
		}
	}
	// Counted only now, so a typo doesn't cost anyone their turn.
	if !s.lim.ok("post"+ip, 1, 20*time.Second) || (p.Thread == 0 && !s.lim.ok("thread"+ip, 1, 5*time.Minute)) {
		s.msg(w, 429, "you're posting too fast (20 seconds between posts, 5 minutes between threads)")
		return
	}

	var full, thumb []byte
	if hasImage {
		var data []byte
		f, _, err := r.FormFile("image")
		if err == nil {
			data, err = io.ReadAll(io.LimitReader(f, maxUpload))
			f.Close()
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		res, err := s.scanImage(r.Context(), data)
		if bad(err) {
			return
		}
		if res.Gore >= s.refuse || res.Porn >= s.refuse { // never written to disk
			log.Printf("refused image from %s: gore=%.2f porn=%.2f", ip, res.Gore, res.Porn)
			s.msg(w, 403, "image refused by the automatic check")
			return
		}
		if blocked, err := s.st.imageBlocked(res.Prints); err != nil {
			s.fail(w, err)
			return
		} else if blocked {
			log.Printf("refused blocked image from %s", ip)
			s.msg(w, 403, "that image has been removed before and can't be posted")
			return
		}
		b := make([]byte, 16)
		rand.Read(b)
		p.File, p.W, p.H = hex.EncodeToString(b), res.W, res.H
		p.Gore, p.Porn = float64(res.Gore), float64(res.Porn)
		full, thumb = res.Image, res.Thumb
		p.Bytes = int64(len(full) + len(thumb))
		p.Print = res.Prints[0]
		p.Trust = s.trustKey(w, r, ip)
		trusted, err := s.st.trusted(p.Trust)
		if err != nil {
			s.fail(w, err)
			return
		}
		if trusted && max(res.Gore, res.Porn) < unsure {
			_, err = s.st.db.Exec("UPDATE trust SET last_at=? WHERE ip_hash=?", p.Created, p.Trust)
			if err != nil {
				s.fail(w, err)
				return
			}
		} else {
			p.Approved = false
			p.Why = strings.TrimPrefix(p.Why+", image", ", ")
		}
	}

	if p.Approved && p.Thread == 0 && !s.fixed.ok("threads", threadsHourly, time.Hour) {
		s.msg(w, 429, "too many new threads right now, try again later or reply to one")
		return
	}

	s.postMu.Lock()
	defer s.postMu.Unlock()
	if err := s.st.hasRoom(p.Bytes, s.maxDisk); bad(err) {
		return
	}
	if err := s.st.insert(p, full, thumb); err != nil {
		log.Print("insert: ", err)
		s.msg(w, 503, "couldn't save the post, the queue may be full")
		return
	}
	if p.Approved {
		s.render(w, 200, "msg", map[string]any{"Text": "post successful", "OK": true, "Back": p.ID})
		return
	}
	s.msg(w, 202, "thank you! your post is waiting for approval")
}

func (s *server) reportForm(w http.ResponseWriter, r *http.Request) {
	s.render(w, 200, "report", map[string]any{"ID": pathID(r), "Captcha": captcha.New()})
}

func (s *server) report(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	ip := s.ip(r)
	if !s.lim.ok("rep"+ip, 5, 10*time.Minute) {
		s.msg(w, 429, "too many reports, try later")
		return
	}
	reason := r.PostFormValue("reason")
	if reason != "illegal" && reason != "spam" && reason != "other" {
		s.msg(w, 400, "pick a reason")
		return
	}
	p, err := s.st.one(pathID(r))
	if err != nil {
		s.fail(w, err)
		return
	}
	if ok, _ := s.visible(p); !ok {
		s.msg(w, 404, "post not found")
		return
	}
	if !captcha.VerifyString(r.PostFormValue("captcha_id"), strings.TrimSpace(r.PostFormValue("captcha"))) {
		s.msg(w, 400, "wrong or expired captcha")
		return
	}
	if err := s.st.report(p.ID, ip, s.network(r), reason); err != nil {
		s.fail(w, err)
		return
	}
	s.msg(w, 200, "report sent, thank you")
}

func (s *server) static(mux *http.ServeMux) {
	for file, ct := range map[string]string{"style.css": "text/css; charset=utf-8", "thank_you.gif": "image/gif"} {
		b, err := assets.ReadFile("static/" + file)
		if err != nil {
			log.Fatal(err)
		}
		mux.HandleFunc("GET /static/"+file, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", ct)
			w.Header().Set("Cache-Control", "public, max-age=3600")
			w.Write(b)
		})
	}
}

func (s *server) public() http.Handler {
	mux := http.NewServeMux()
	s.static(mux)
	mux.HandleFunc("GET /{$}", s.limited("page", pagesPerMinute, s.index))
	mux.HandleFunc("GET /catalog", s.limited("page", pagesPerMinute, s.catalog))
	mux.HandleFunc("GET /thread/{id}", s.limited("page", pagesPerMinute, s.showThread))
	mux.HandleFunc("GET /post/{id}", s.limited("page", pagesPerMinute, s.jump))
	mux.HandleFunc("GET /img/{file}", s.limited("img", imagesPerMinute, s.image(false)))
	mux.HandleFunc("GET /captcha/{id}", s.captchaImg)
	mux.HandleFunc("GET /report/{id}", s.limited("page", pagesPerMinute, s.reportForm))
	mux.HandleFunc("GET /rules", func(w http.ResponseWriter, r *http.Request) { s.render(w, 200, "rules", nil) })
	mux.HandleFunc("POST /post", s.submit)
	mux.HandleFunc("POST /report/{id}", s.report)
	mux.HandleFunc("GET /staff", s.limited("page", pagesPerMinute, s.staffPage))
	mux.HandleFunc("POST /staff/login", s.limited("page", pagesPerMinute, s.staffLogin))
	mux.HandleFunc("POST /staff/logout", s.limited("page", pagesPerMinute, s.staffLogout))
	mux.HandleFunc("POST /staff/lock/{id}", s.limited("page", pagesPerMinute, s.staffLock))
	s.adminRoutes(func(route string, h func(http.ResponseWriter, *http.Request)) {
		kind, most := "page", pagesPerMinute
		if strings.Contains(route, "/img/") {
			kind, most = "img", imagesPerMinute
		}
		mux.HandleFunc(route, s.limited(kind, most, s.adminOnly(h)))
	})
	h := secure(http.NewCrossOriginProtection().Handler(mux))
	if s.proxy == "" {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-Proto") == "http" { // passwords must never travel in the clear
			http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusPermanentRedirect)
			return
		}
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		h.ServeHTTP(w, r)
	})
}

// ---- admin, on a localhost-only port and behind the admin login at /staff ----

type queued struct {
	view
	Reports int64
	Reasons string
}

// list finds posts along with their reports.
func (s *server) list(where string) ([]queued, error) {
	ps, err := s.st.query(where)
	if err != nil {
		return nil, err
	}
	var out []queued
	for _, p := range ps {
		q := queued{view: toView(p)}
		if err := s.st.db.QueryRow("SELECT COUNT(*), COALESCE(GROUP_CONCAT(reason, ', '),'') FROM reports WHERE post_id=?", p.ID).Scan(&q.Reports, &q.Reasons); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, nil
}

func (s *server) adminPage(w http.ResponseWriter, r *http.Request) {
	pending, e1 := s.list("WHERE approved=0 AND locked=0 ORDER BY id")
	locked, e6 := s.list("WHERE locked=1 ORDER BY id")
	reported, e2 := s.list("WHERE approved=1 AND id IN (SELECT post_id FROM reports) ORDER BY id")
	recent, e3 := s.list("WHERE approved=1 ORDER BY id DESC LIMIT 50")
	blocked, e4 := s.st.blockedImages()
	bans, e5 := s.st.bans()
	jannies, e7 := s.st.jannies()
	history, e8 := s.st.staffLog()
	if err := errors.Join(e1, e2, e3, e4, e5, e6, e7, e8); err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, 200, "admin", map[string]any{"Pending": pending, "Locked": locked, "Reported": reported, "Recent": recent, "Blocked": blocked, "Bans": bans, "Jannies": jannies, "Log": history})
}

// blockImage remembers a post's image so it can't be uploaded again.
func (s *server) blockImage(ctx context.Context, p *post) error {
	if p.File == "" {
		return nil
	}
	if p.Print == "" { // stored before fingerprints existed
		b, err := os.ReadFile(filepath.Join(s.st.img, p.File+".jpg"))
		if err != nil {
			return err
		}
		res, err := s.scanImage(ctx, b)
		if err != nil {
			return err
		}
		p.Print = res.Prints[0]
	}
	_, err := s.st.db.Exec("INSERT OR IGNORE INTO blocked_images VALUES (?,?)", p.Print, time.Now().Unix())
	return err
}

// banNote says which post earned the ban, since the post itself gets deleted.
func banNote(p *post) string {
	text := []rune(strings.Join(strings.Fields(p.Subject+" "+p.Body), " "))
	if len(text) > 80 {
		text = append(text[:80], '…')
	}
	n := "No." + strconv.FormatInt(p.ID, 10) + " " + p.Name + p.Trip
	if p.File != "" {
		n += " [image]"
	}
	if len(text) > 0 {
		n += ": " + string(text)
	}
	return n
}

func (s *server) ban(p *post) error {
	if p.IP == "" { // older than 30 days, so the address is forgotten
		return nil
	}
	_, err := s.st.db.Exec("INSERT OR REPLACE INTO bans VALUES (?,?,?)", p.IP, time.Now().Add(30*24*time.Hour).Unix(), banNote(p))
	return err
}

func (s *server) unban(w http.ResponseWriter, r *http.Request) {
	if _, err := s.st.db.Exec("DELETE FROM bans WHERE ip_hash=?", r.PostFormValue("ip")); err != nil {
		s.fail(w, err)
		return
	}
	s.note("admin", "unbanned someone")
	http.Redirect(w, r, "/staff/admin", http.StatusSeeOther)
}

func (s *server) unblock(w http.ResponseWriter, r *http.Request) {
	if _, err := s.st.db.Exec("DELETE FROM blocked_images WHERE print=?", r.PostFormValue("print")); err != nil {
		s.fail(w, err)
		return
	}
	s.note("admin", "unblocked an image")
	http.Redirect(w, r, "/staff/admin", http.StatusSeeOther)
}

func (s *server) adminAct(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	p, err := s.st.one(id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if p != nil {
		s.postMu.Lock()
		defer s.postMu.Unlock()
		switch r.PostFormValue("do") {
		case "approve":
			err = s.st.approve(id)
		case "lock": // hide first; nothing after this may undo it
			if err = s.st.lock(id, "locked by staff"); err == nil {
				err = errors.Join(s.ban(p), s.st.distrust(p.Trust), s.blockImage(r.Context(), p))
			}
		case "ban":
			err = s.ban(p)
			err = errors.Join(err, s.st.distrust(p.Trust), s.blockImage(r.Context(), p))
			if err == nil {
				err = s.st.delete(id)
			}
		case "block":
			err = errors.Join(s.st.distrust(p.Trust), s.blockImage(r.Context(), p))
			if err == nil {
				err = s.st.delete(id)
			}
		case "delete":
			err = s.st.delete(id)
		}
		if errors.Is(err, errLocked) {
			s.msg(w, 409, errLocked.Error())
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		if do := map[string]string{"approve": "approved", "lock": "locked and banned", "ban": "deleted and banned",
			"block": "deleted and blocked the image of", "delete": "deleted"}[r.PostFormValue("do")]; do != "" {
			s.note("admin", do+" No."+strconv.FormatInt(id, 10))
		}
	}
	http.Redirect(w, r, "/staff/admin", http.StatusSeeOther)
}

// adminOK checks the admin password and, if it is set up, the 2FA code.
func (s *server) adminOK(pw, code string) bool {
	if !checkPassword(s.pwHash, pw) {
		return false
	}
	if s.totp == nil {
		return true
	}
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	// Kept in the database, so a restart doesn't let a code work twice.
	last, err := s.st.num("SELECT COALESCE(MAX(last_step),0) FROM admin_code")
	if err != nil {
		log.Print("2FA: ", err)
		return false
	}
	step := totpStep(s.totp, code, time.Now(), last)
	if step == 0 {
		return false
	}
	if _, err := s.st.db.Exec("INSERT OR REPLACE INTO admin_code VALUES (1,?)", step); err != nil {
		log.Print("2FA: ", err)
		return false
	}
	return true
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if !s.fixed.ok("login", 5, time.Minute) {
		s.msg(w, 429, "too many attempts, wait a minute")
		return
	}
	ok := s.adminOK(r.PostFormValue("password"), r.PostFormValue("code"))
	if !ok {
		log.Print("failed admin login")
		s.msg(w, 403, "wrong password or code")
		return
	}
	b := make([]byte, 32)
	rand.Read(b)
	t := hex.EncodeToString(b)
	s.sessMu.Lock()
	s.sess[t] = time.Now().Add(8 * time.Hour)
	s.sessMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "zato_admin", Value: t, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 8 * 3600})
	http.Redirect(w, r, "/staff/admin", http.StatusSeeOther)
}

// adminRoutes are the same on both ports. The caller must check the login.
func (s *server) adminRoutes(add func(string, func(http.ResponseWriter, *http.Request))) {
	add("GET /staff/admin", s.adminPage)
	add("GET /staff/img/{file}", s.image(true))
	add("POST /staff/act/{id}", s.adminAct)
	add("POST /staff/unblock", s.unblock)
	add("POST /staff/unban", s.unban)
	add("POST /staff/janny", s.jannyLogin)
	add("POST /staff/janny/off", s.jannyOff)
}

func (s *server) admin() http.Handler {
	in := http.NewServeMux()
	in.HandleFunc("GET /{$}", s.adminPage)
	s.adminRoutes(in.HandleFunc)
	in.HandleFunc("POST /staff/logout", func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie("zato_admin")
		s.sessMu.Lock()
		delete(s.sess, c.Value)
		s.sessMu.Unlock()
		http.Redirect(w, r, "/staff/admin", http.StatusSeeOther)
	})
	mux := http.NewServeMux()
	s.static(mux)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("zato_admin"); err == nil {
			s.sessMu.Lock()
			exp, ok := s.sess[c.Value]
			s.sessMu.Unlock()
			if ok && time.Now().Before(exp) {
				in.ServeHTTP(w, r)
				return
			}
		}
		s.render(w, 401, "login", map[string]any{"TOTP": s.totp != nil})
	})
	_, port, _ := net.SplitHostPort(s.adminAt)
	guard := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "127.0.0.1:"+port && r.Host != "localhost:"+port { // stops DNS rebinding
			http.Error(w, "wrong host", 421)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		mux.ServeHTTP(w, r)
	})
	return secure(http.NewCrossOriginProtection().Handler(guard))
}

func loopback(addr string) error {
	h, _, err := net.SplitHostPort(addr)
	if a, e := netip.ParseAddr(h); err != nil || e != nil || !a.IsLoopback() {
		return errors.New(addr + " is not a loopback address; put a reverse proxy in front instead")
	}
	return nil
}

func newServer() (*server, error) {
	dir := dataDir()
	st, err := openStore(dir)
	if err != nil {
		return nil, err
	}
	f, err := loadFilter(env("ZATO_LISTS", "lists"), env("ZATO_CONFIG", "config"))
	if err != nil {
		return nil, err
	}
	ips, err := loadIPs(env("ZATO_LISTS", "lists"))
	if err != nil {
		return nil, err
	}
	pw, err := os.ReadFile(filepath.Join(dir, "admin.hash"))
	if err != nil {
		return nil, errors.New("no admin password yet: run `zato set-password`")
	}
	totp, err := loadTOTP()
	if err != nil {
		return nil, err
	}
	key := filepath.Join(dir, "secret.key")
	secret, err := os.ReadFile(key)
	if errors.Is(err, os.ErrNotExist) {
		secret = make([]byte, 32)
		rand.Read(secret)
		err = os.WriteFile(key, secret, 0o600)
	}
	if err != nil {
		return nil, err
	}
	if len(secret) != 32 {
		return nil, errors.New("secret.key is damaged")
	}
	tpl, err := template.ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	logo, err := assets.ReadFile("static/logo.txt")
	if err != nil {
		return nil, err
	}
	proxy := os.Getenv("ZATO_BEHIND_PROXY")
	if proxy != "" && proxy != "1" && proxy != "cloudflare" {
		return nil, errors.New("ZATO_BEHIND_PROXY must be empty, 1 or cloudflare")
	}
	pct := envInt("ZATO_REFUSE_PERCENT", 70)
	if pct < 1 || pct > 100 {
		return nil, errors.New("ZATO_REFUSE_PERCENT must be 1 to 100")
	}
	return &server{st: st, f: f, ips: ips, secret: secret, tpl: tpl, logo: string(logo), pwHash: string(pw), totp: totp,
		proxy: proxy, gate: newGate(), approve: os.Getenv("ZATO_APPROVE") == "1", refuse: float32(pct) / 100, maxDisk: envInt("ZATO_MAX_DISK_MB", 5000) << 20,
		adminAt: env("ZATO_ADMIN", "127.0.0.1:3004"), sess: map[string]time.Time{}, staffSess: map[string]staffSession{}, scanSem: make(chan struct{}, 4), uploads: make(chan struct{}, 64),
		scan: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath())
		}}}}, nil
}

func runWeb() error {
	s, err := newServer()
	if err != nil {
		return err
	}
	addr := env("ZATO_LISTEN", "127.0.0.1:3003")
	for _, a := range []string{addr, s.adminAt} {
		if err := loopback(a); err != nil {
			return err
		}
	}
	go func() {
		for {
			if err := s.st.housekeeping(); err != nil {
				log.Print("housekeeping: ", err)
			}
			time.Sleep(time.Hour)
		}
	}()
	serve := func(a string, h http.Handler) error {
		return (&http.Server{Addr: a, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 60 * time.Second,
			WriteTimeout: 90 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}).ListenAndServe()
	}
	log.Printf("board http://%s  admin http://%s", addr, s.adminAt)
	errc := make(chan error, 2)
	go func() { errc <- serve(addr, s.public()) }()
	go func() { errc <- serve(s.adminAt, s.admin()) }()
	return <-errc
}
