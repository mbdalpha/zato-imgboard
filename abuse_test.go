package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dchest/captcha"
)

func TestLimiterSurvivesFlood(t *testing.T) {
	var l limiter
	start := time.Now()
	for i := range 3 * limiterMax {
		if !l.ok(fmt.Sprint(i), 1, time.Minute) {
			t.Fatal("a new visitor was refused after", i)
		}
	}
	if len(l.m) > limiterMax {
		t.Error("limiter grew to", len(l.m))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Error("flood handling is slow:", d)
	}
	if !l.ok("a", 1, time.Minute) || l.ok("a", 1, time.Minute) {
		t.Error("limiter stopped limiting")
	}
}

func TestReportAbuse(t *testing.T) {
	e := setup(t)
	for i := range 13 {
		if err := e.s.st.insert(&post{Approved: true, Created: int64(i + 1)}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	send := func(answer bool) int {
		id := captcha.New()
		v := url.Values{"reason": {"spam"}, "captcha_id": {id}, "captcha": {""}}
		if answer {
			for _, d := range store_.Get(id, false) {
				v.Set("captcha", v.Get("captcha")+string('0'+rune(d)))
			}
		}
		c, _ := e.form(http.DefaultClient, e.pub.URL+"/report/1", v)
		return c
	}
	if send(false) != 400 {
		t.Error("report accepted without a captcha")
	}
	if n, _ := e.s.st.num("SELECT COUNT(*) FROM reports"); n != 0 {
		t.Error("refused report was saved")
	}
	if c := send(true); c != 200 {
		t.Error("good report refused", c)
	}
	if _, b := e.get(http.DefaultClient, e.pub.URL+"/report/1"); !strings.Contains(b, `name="captcha"`) {
		t.Error("no captcha on the report form")
	}

	// Many addresses in one network are one reporter.
	for i := range 20 {
		e.s.st.report(2, fmt.Sprint(i), "same net", "spam")
	}
	if p, _ := e.s.st.one(2); p.Locked {
		t.Error("one network hid a post")
	}
	s := &server{secret: []byte("k"), proxy: "1"}
	network := func(x string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("X-Forwarded-For", x)
		return s.network(r)
	}
	if network("2001:db8:1:1::1") != network("2001:db8:1:ffff::1") || network("2001:db8:1::1") == network("2001:db8:2::1") || network("1.2.3.4") == network("1.2.3.5") {
		t.Error("networks grouped wrongly")
	}

	for id := int64(3); id <= 13; id++ {
		for i := range 3 {
			e.s.st.report(id, fmt.Sprint(i), fmt.Sprint(i), "spam")
		}
	}
	if n, _ := e.s.st.num("SELECT COUNT(*) FROM posts WHERE locked=1"); n != hidesHourly {
		t.Error("reports hid", n, "posts in an hour")
	}
	if n, _ := e.s.st.num("SELECT COUNT(*) FROM reports WHERE post_id=13"); n != 3 {
		t.Error("reports past the cap were lost")
	}
}

func TestJunkDoesNotUseSharedBudget(t *testing.T) {
	e := setup(t)
	for range 70 {
		e.s.lim = limiter{} // each one from a "new" address
		c, b := e.postLimited(map[string]string{"body": "words without a captcha answer", "captcha": "000"}, nil)
		e.want(400, c, b)
	}
	e.s.lim = limiter{}
	c, b := e.postLimited(map[string]string{"body": "an honest thread after the junk"}, nil)
	e.want(200, c, b)
}

func TestFloodCaps(t *testing.T) {
	e := setup(t)
	names := strings.Fields("apples bridges candles deserts engines forests gardens harbours islands jackets")
	for i, n := range names {
		e.s.lim = limiter{}
		c, b := e.postLimited(map[string]string{"body": "a thread all about " + n}, nil)
		if e.want(200, c, b); i == threadsHourly {
			break
		}
	}
	e.s.lim = limiter{}
	c, b := e.postLimited(map[string]string{"body": "one more thread about kettles"}, nil)
	e.want(429, c, b)
	e.s.lim = limiter{}
	c, b = e.postLimited(map[string]string{"thread": "1", "body": "replies should still work fine"}, nil)
	e.want(200, c, b)

	for i := range pendingEach + 1 {
		c, b := e.post(map[string]string{"thread": "1", "body": "picture"}, pngOf(scene(uint32(20+i), 300, 300)))
		if i < pendingEach {
			e.want(202, c, b)
		} else {
			e.want(429, c, b)
		}
	}
}

func TestTrustIsPerBrowser(t *testing.T) {
	e := setup(t)
	e.s.st.db.Exec("INSERT INTO trust VALUES (?,3,?)", e.trust(), time.Now().Unix())
	key := func(cookie string) (string, *http.Response) {
		r, w := httptest.NewRequest("GET", "/", nil), httptest.NewRecorder()
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "zato_poster", Value: cookie})
		}
		return e.s.trustKey(w, r, e.me()), w.Result()
	}
	other, resp := key("")
	if ok, _ := e.s.st.trusted(other); ok {
		t.Error("another browser on the same address is trusted")
	}
	c := resp.Cookies()
	if len(c) != 1 || !c[0].HttpOnly {
		t.Fatal("no cookie for a new browser")
	}
	if again, _ := key(c[0].Value); again != other {
		t.Error("cookie does not identify the browser")
	}
	r, err := http.Get(e.pub.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	if len(r.Cookies()) != 0 {
		t.Error("readers get a cookie")
	}
}

func TestAdminCodeSurvivesRestart(t *testing.T) {
	e := setup(t)
	secret := []byte("12345678901234567890")
	e.s.totp = secret
	code := totpCode(secret, time.Now().Unix()/30)
	if !e.s.adminOK("correct horse battery", code) {
		t.Fatal("good login refused")
	}
	fresh := &server{st: e.s.st, pwHash: e.s.pwHash, totp: secret} // same data, empty memory
	if fresh.adminOK("correct horse battery", code) {
		t.Error("code worked again after a restart")
	}
}
