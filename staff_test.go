package main

import (
	"encoding/base32"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func (e *env_) form(c *http.Client, u string, v url.Values) (int, string) {
	e.Helper()
	e.s.lim, e.s.fixed = limiter{}, limiter{}
	r, err := c.PostForm(u, v)
	if err != nil {
		e.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(b)
}

func TestJannies(t *testing.T) {
	e := setup(t)
	e.login()
	jar, _ := cookiejar.New(nil)
	jan := &http.Client{Jar: jar}
	anon := &http.Client{}
	img := pngOf(scene(5, 400, 300))
	c, b := e.post(map[string]string{"body": "thread for the jannies"}, nil)
	e.want(200, c, b)
	c, b = e.post(map[string]string{"thread": "1", "body": "zz-janny-target"}, img)
	e.want(202, c, b)

	pass := regexp.MustCompile(`password: (\S+?)<br>2FA key: ([A-Z2-7]+)<`)
	issue := func(v url.Values) (string, []byte) {
		t.Helper()
		c, b := e.form(e.admin, e.adm.URL+"/staff/janny", v)
		m := pass.FindStringSubmatch(b)
		if c != 200 || m == nil {
			t.Fatal("no login issued", c, b)
		}
		k, err := base32.StdEncoding.DecodeString(m[2])
		if err != nil {
			t.Fatal(err)
		}
		return m[1], k
	}
	enter := func(nick, pw, code string) int {
		c, _ := e.form(jan, e.pub.URL+"/staff/login", url.Values{"nick": {nick}, "password": {pw}, "code": {code}})
		return c
	}
	now := func(k []byte) string { return totpCode(k, time.Now().Unix()/30) }

	// Accounts are made on the admin page only, by the admin only.
	e.form(anon, e.adm.URL+"/staff/janny", url.Values{"nick": {"mallory"}})
	e.form(anon, e.pub.URL+"/janny", url.Values{"nick": {"mallory"}})
	if l, _ := e.s.st.jannies(); len(l) != 0 {
		t.Fatal("a stranger made an account")
	}
	pw, key := issue(url.Values{"nick": {"Bob"}})
	for _, n := range []string{"bob", "admin", "<b>", ""} {
		if c, _ := e.form(e.admin, e.adm.URL+"/staff/janny", url.Values{"nick": {n}}); c < 400 {
			t.Error("accepted name", n)
		}
	}

	code := now(key)
	if enter("bob", "wrong", code) != 403 || enter("bob", pw, "") != 403 || enter("nobody", pw, code) != 403 || enter("nobody", "", "") != 403 {
		t.Error("bad login accepted")
	}
	if c := enter("bob", pw, code); c != 200 {
		t.Fatal("good login refused", c)
	}
	if enter("bob", pw, code) != 403 {
		t.Error("a code worked twice")
	}

	// The queue and its images stay hidden from a janny.
	p, _ := e.s.st.one(2)
	if c, _ := e.get(jan, e.pub.URL+"/img/"+p.File+".jpg"); c != 404 {
		t.Error("janny can open a queued image")
	}
	c, _ = e.form(jan, e.pub.URL+"/staff/lock/2", nil)
	if c != 404 {
		t.Error("janny touched a queued post", c)
	}
	e.act(2, "approve")

	// The button shows for jannies only, and only works for them.
	if _, b := e.get(anon, e.pub.URL+"/thread/1"); strings.Contains(b, "/staff") {
		t.Error("visitors see staff controls")
	}
	for _, u := range []string{"/", "/thread/1"} {
		if _, b := e.get(jan, e.pub.URL+u); !strings.Contains(b, `action="/staff/lock/2"`) {
			t.Error("no lock button on", u)
		}
	}
	if c, _ := e.form(anon, e.pub.URL+"/staff/lock/2", nil); c != 403 {
		t.Error("stranger could lock", c)
	}

	// Reports show without the hashed address.
	e.s.st.report(2, "someone", "someone", "spam")
	if c, b := e.get(jan, e.pub.URL+"/staff"); c != 200 || !strings.Contains(b, "zz-janny-target") || !strings.Contains(b, "spam") || strings.Contains(b, p.IP) {
		t.Error("staff page wrong", c)
	}

	// A janny's session is worth nothing on the admin side.
	u, _ := url.Parse(e.pub.URL)
	for _, ck := range jar.Cookies(u) {
		for _, name := range []string{ck.Name, "zato_admin"} {
			r, _ := http.NewRequest("GET", e.adm.URL+"/", nil)
			r.AddCookie(&http.Cookie{Name: name, Value: ck.Value})
			resp, err := anon.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 401 {
				t.Error("janny got into admin with", name)
			}
		}
	}

	// Locking hides the post but leaves the ban and image block to the admin.
	if c, _ := e.form(jan, e.pub.URL+"/staff/lock/2", url.Values{"from": {"staff"}}); c != 200 {
		t.Fatal("lock failed", c)
	}
	got, _ := e.s.st.one(2)
	bans, _ := e.s.st.bans()
	blocked, _ := e.s.st.blockedImages()
	if !got.Locked || got.Why != "locked by janny bob" || got.IP != p.IP || len(bans) != 0 || len(blocked) != 0 {
		t.Error("wrong result of a janny lock", got, bans, blocked)
	}
	if c, _ := e.get(anon, e.pub.URL+"/img/"+p.File+".jpg"); c != 404 {
		t.Error("image still up")
	}
	if _, b := e.get(e.admin, e.adm.URL+"/"); !strings.Contains(b, "bob locked No.2") || !strings.Contains(b, "keep locked + ban") {
		t.Error("admin page lacks the log line or the ban button")
	}
	e.act(2, "lock")
	bans, _ = e.s.st.bans()
	blocked, _ = e.s.st.blockedImages()
	if len(bans) != 1 || len(blocked) != 1 {
		t.Error("admin's OK did not ban and block")
	}
	if c, _ := e.form(jan, e.pub.URL+"/staff/lock/2", nil); c != 404 {
		t.Error("janny could re-lock a locked post", c)
	}

	// A new login or switching off ends the session at once.
	pw2, key2 := issue(url.Values{"nick": {"bob"}, "again": {"1"}})
	if c, _ := e.get(jan, e.pub.URL+"/staff"); c != 401 {
		t.Error("old session survived a new login", c)
	}
	if enter("bob", pw, now(key)) != 403 {
		t.Error("old password still works")
	}
	if c := enter("bob", pw2, now(key2)); c != 200 {
		t.Fatal("new login refused", c)
	}
	e.form(e.admin, e.adm.URL+"/staff/janny/off", url.Values{"nick": {"bob"}})
	if c, _ := e.form(jan, e.pub.URL+"/staff/lock/1", nil); c != 403 {
		t.Error("switched-off janny could lock", c)
	}
	if enter("bob", pw2, totpCode(key2, time.Now().Unix()/30+1)) != 403 {
		t.Error("switched-off janny could log in")
	}
}

func TestStaffLoginLimitsAndCookie(t *testing.T) {
	e := setup(t)
	last := 0
	for range 6 {
		r, err := http.PostForm(e.pub.URL+"/staff/login", url.Values{"nick": {"x"}})
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		last = r.StatusCode
	}
	if last != 429 {
		t.Error("guessing is not limited", last)
	}
	e.s.proxy = "cloudflare"
	if c := e.s.staffCookie("v", 1); !c.Secure || !c.HttpOnly || c.Name != "__Host-zato_staff" {
		t.Error("weak cookie", c)
	}
	if c, _ := e.form(http.DefaultClient, e.pub.URL+"/staff/login", nil); c != 403 { // no visitor address
		t.Error("login worked without a visitor address", c)
	}
}

func TestAdminAtStaff(t *testing.T) {
	e := setup(t)
	jar, _ := cookiejar.New(nil)
	me := &http.Client{Jar: jar}
	anon := &http.Client{}
	enter := func(pw, code string) int {
		c, _ := e.form(me, e.pub.URL+"/staff/login", url.Values{"nick": {"admin"}, "password": {pw}, "code": {code}})
		return c
	}
	const pw = "correct horse battery"
	e.s.totp = nil
	if enter(pw, "") != 403 {
		t.Fatal("public admin login worked without 2FA set up")
	}
	e.s.totp = []byte("12345678901234567890")
	code := totpCode(e.s.totp, time.Now().Unix()/30)
	if enter(pw, "") != 403 || enter("wrong", code) != 403 {
		t.Fatal("bad admin login accepted")
	}

	c, b := e.post(map[string]string{"body": "thread waiting on the admin"}, pngOf(scene(6, 400, 300)))
	e.want(202, c, b)
	p, _ := e.s.st.one(1)
	pic := e.pub.URL + "/staff/img/" + p.File + ".jpg"

	// Every admin route refuses strangers and jannies.
	e.s.staffSess["jan"] = staffSession{"bob", time.Now().Add(time.Hour)}
	for _, token := range []string{"", "jan"} {
		for _, route := range []string{"GET /staff/admin", "GET /staff/img/" + p.File + ".jpg", "POST /staff/act/1", "POST /staff/unban", "POST /staff/unblock", "POST /staff/janny", "POST /staff/janny/off"} {
			m, path, _ := strings.Cut(route, " ")
			r, _ := http.NewRequest(m, e.pub.URL+path, strings.NewReader("do=approve&nick=eve"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.AddCookie(&http.Cookie{Name: "zato_staff", Value: token})
			resp, err := anon.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 403 {
				t.Error(route, "answered", resp.StatusCode, "to", token)
			}
		}
	}
	if p, _ := e.s.st.one(1); p.Approved {
		t.Fatal("approved without the admin")
	}

	if c := enter(pw, code); c != 200 {
		t.Fatal("admin login refused", c)
	}
	if enter(pw, code) != 403 {
		t.Error("admin code worked twice")
	}
	if c, b := e.get(me, e.pub.URL+"/staff"); c != 200 || !strings.Contains(b, "waiting for approval") || !strings.Contains(b, "/staff/act/1") {
		t.Error("no admin page", c)
	}
	r, err := me.Get(pic)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 200 || r.Header.Get("Cache-Control") != "no-store" {
		t.Error("queued image missing or cacheable", r.StatusCode, r.Header.Get("Cache-Control"))
	}
	if c, _ := e.form(me, e.pub.URL+"/staff/act/1", url.Values{"do": {"approve"}}); c != 200 {
		t.Error("approve failed", c)
	}
	if c, _ := e.get(anon, e.pub.URL+"/thread/1"); c != 200 {
		t.Error("approved thread not live", c)
	}
	e.form(me, e.pub.URL+"/staff/logout", nil)
	if c, _ := e.get(me, e.pub.URL+"/staff/admin"); c != 403 {
		t.Error("still in after logging out", c)
	}

	e.s.lim, e.s.fixed = limiter{}, limiter{}
	for range 20 {
		e.s.adminEnter("", "")
	}
	if e.s.adminEnter(pw, totpCode(e.s.totp, time.Now().Unix()/30+1)) != "" {
		t.Error("admin guesses are not limited overall")
	}
}

func TestForcesHTTPS(t *testing.T) {
	e := setup(t)
	e.s.proxy = "cloudflare"
	srv := httptest.NewServer(e.s.public())
	defer srv.Close()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for proto, want := range map[string]int{"http": 308, "https": 401} {
		r, _ := http.NewRequest("GET", srv.URL+"/staff?a=b", nil)
		r.Host = "zato.love"
		r.Header.Set("X-Forwarded-Proto", proto)
		resp, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want || (want == 308 && resp.Header.Get("Location") != "https://zato.love/staff?a=b") {
			t.Error(proto, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}
