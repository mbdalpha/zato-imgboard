package main

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dchest/captcha"
)

var store_ = captcha.NewMemoryStore(1000, time.Hour)

func TestMain(m *testing.M) {
	captcha.SetCustomStore(store_)
	dir, _ := os.MkdirTemp("", "zato")
	os.Setenv("ZATO_DATA", dir)
	h, _ := hashPassword("correct horse battery")
	os.WriteFile(filepath.Join(dir, "admin.hash"), []byte(h), 0o600)
	go func() { fmt.Fprintln(os.Stderr, "scanner:", runScanner()) }()
	for i := 0; ; i++ {
		if c, err := net.Dial("unix", socketPath()); err == nil {
			c.Close()
			break
		}
		if i == 200 {
			fmt.Fprintln(os.Stderr, "scanner did not start; is ORT_LIB set?")
			os.Exit(1)
		}
		time.Sleep(50 * time.Millisecond)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type env_ struct {
	*testing.T
	s        *server
	pub, adm *httptest.Server
	admin    *http.Client
}

func setup(t *testing.T) *env_ {
	s, err := newServer()
	if err != nil {
		t.Fatal(err)
	}
	s.st.db.Close()
	if s.st, err = openStore(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	adm := httptest.NewUnstartedServer(nil)
	s.adminAt = adm.Listener.Addr().String()
	adm.Config.Handler = s.admin()
	adm.Start()
	pub := httptest.NewServer(s.public())
	jar, _ := cookiejar.New(nil)
	e := &env_{t, s, pub, adm, &http.Client{Jar: jar}}
	t.Cleanup(func() { pub.Close(); adm.Close(); s.st.db.Close() })
	return e
}

func (e *env_) get(c *http.Client, u string) (int, string) {
	r, err := c.Get(u)
	if err != nil {
		e.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(b)
}

func (e *env_) post(fields map[string]string, img []byte, hdr ...string) (int, string) {
	e.s.lim, e.s.fixed = limiter{}, limiter{}
	return e.postLimited(fields, img, hdr...)
}

func (e *env_) postLimited(fields map[string]string, img []byte, hdr ...string) (int, string) {
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	id := captcha.New()
	ans := ""
	for _, d := range store_.Get(id, false) {
		ans += string('0' + rune(d))
	}
	m.WriteField("captcha_id", id)
	if _, set := fields["captcha"]; !set {
		m.WriteField("captcha", ans)
	}
	for k, v := range fields {
		m.WriteField(k, v)
	}
	if img != nil {
		f, _ := m.CreateFormFile("image", "../../evil.php")
		f.Write(img)
	}
	m.Close()
	req, _ := http.NewRequest("POST", e.pub.URL+"/post", &b)
	req.Header.Set("Content-Type", m.FormDataContentType())
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	req.AddCookie(&http.Cookie{Name: "zato_poster", Value: poster})
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		e.Fatal(err)
	}
	defer r.Body.Close()
	o, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(o)
}

func (e *env_) want(code int, got int, body string) {
	e.Helper()
	if got != code {
		m := regexp.MustCompile(`<h1>.*?</h1>`).FindString(body)
		e.Fatalf("status %d, want %d: %s", got, code, m)
	}
}

func (e *env_) act(id int64, do string) {
	e.Helper()
	r, err := e.admin.PostForm(fmt.Sprintf("%s/staff/act/%d", e.adm.URL, id), url.Values{"do": {do}})
	if err != nil || r.StatusCode != 200 {
		e.Fatal("admin action failed", err, r)
	}
	r.Body.Close()
}

func (e *env_) login() {
	r, err := e.admin.PostForm(e.adm.URL+"/login", url.Values{"password": {"correct horse battery"}})
	if err != nil || r.StatusCode != 200 {
		e.Fatal("login failed", err)
	}
	r.Body.Close()
}

func picture(w, h int) *image.RGBA {
	m := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := color.RGBA{uint8(90 + 80*y/h), uint8(140 + 80*y/h), 230, 255} // sky
			if y > h*2/3 {
				c = color.RGBA{40, uint8(120 + (x*7+y*13)%30), 50, 255} // grass
			}
			m.SetRGBA(x, y, c)
		}
	}
	return m
}

func pngOf(m image.Image) []byte { var b bytes.Buffer; png.Encode(&b, m); return b.Bytes() }

func TestFilter(t *testing.T) {
	f, err := loadFilter("lists", "config")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		text string
		want verdict
	}{
		{"hello there, nice weather", allow}, {"what the fuck is this shit", allow}, {"see main.go and e.g. foo.txt", allow},
		{"I live in Scunthorpe", allow}, {"3 1 2 numbers 1999", allow},
		{"jailbait", refuse}, {"J4ILB4IT", refuse}, {"j a i l b a i t", refuse}, {"jail\u200bbait", refuse}, {"ｊａｉｌｂａｉｔ", refuse},
		{"join t.me/abc", refuse}, {"join T[.]me/abc", refuse}, {"discord (dot) gg/x", refuse}, {"http://foo.bit.ly/x", refuse}, {"x pornhub.com", refuse},
		{"https://example.com", hold}, {"http://1.2.3.4/a", hold}, {"www.example.com", hold},
	} {
		if got, why := f.check(c.text); got != c.want {
			t.Errorf("%q: got %d (%s), want %d", c.text, got, why, c.want)
		}
	}
	if _, err := loadFilter(t.TempDir(), "config"); err == nil {
		t.Error("ran without blocklists")
	}
}

func TestMarkup(t *testing.T) {
	got := string(markup("<script>alert(1)</script>\n>green\n>>12 \"x\""))
	want := `&lt;script&gt;alert(1)&lt;/script&gt;<br><span class="green">&gt;green</span><br><a class="q" href="/post/12">&gt;&gt;12</a> &#34;x&#34;`
	if got != want {
		t.Error(got)
	}
}

func TestOrientation(t *testing.T) {
	src := image.NewRGBA(image.Rect(0, 0, 32, 16))
	for y := 0; y < 16; y++ {
		for x := 0; x < 32; x++ {
			src.SetRGBA(x, y, color.RGBA{0, 0, 0, 255})
			if x < 8 && y < 8 {
				src.SetRGBA(x, y, color.RGBA{255, 255, 255, 255}) // white top left
			}
		}
	}
	var b bytes.Buffer
	jpeg.Encode(&b, src, nil)
	exif := []byte("Exif\x00\x00MM\x00\x2a\x00\x00\x00\x08\x00\x01\x01\x12\x00\x03\x00\x00\x00\x01\x00\x06\x00\x00\x00\x00\x00\x00")
	d := append([]byte{0xFF, 0xD8, 0xFF, 0xE1, 0, byte(len(exif) + 2)}, exif...)
	d = append(d, b.Bytes()[2:]...)
	if o := orientation(d); o != 6 {
		t.Fatal("orientation", o)
	}
	r := orient(src, 6) // rotate 90 clockwise: top left goes to top right
	if r.Rect.Dx() != 16 || r.RGBAAt(12, 3).R != 255 || r.RGBAAt(3, 3).R != 0 {
		t.Error("wrong rotation")
	}
	for i := range d { // truncated files must not panic
		orientation(d[:i])
	}
}

func TestLiveUntilReported(t *testing.T) {
	e := setup(t)
	e.s.st.db.Exec("INSERT INTO trust VALUES (?,3,?)", e.trust(), time.Now().Unix())
	c, b := e.post(map[string]string{"body": "look at https://example.com"}, pngOf(picture(300, 300)))
	e.want(200, c, b)
	p, _ := e.s.st.one(1)
	pic := e.pub.URL + "/img/" + p.File + ".jpg"
	for i, want := range []int{200, 200, 404} {
		if c, _ := e.get(http.DefaultClient, pic); c != 200 {
			t.Fatal("image hidden early after", i, "reports")
		}
		e.s.st.report(1, fmt.Sprint(i), fmt.Sprint(i), "illegal")
		if c, _ := e.get(http.DefaultClient, pic); c != want {
			t.Errorf("after %d reports: %d, want %d", i+1, c, want)
		}
	}
	e.s.st.db.Exec("UPDATE posts SET created_at=?", time.Now().Unix()-8*86400)
	e.s.st.housekeeping()
	if p, _ := e.s.st.one(1); p == nil {
		t.Error("reported post deleted before review")
	}
}

func TestBoard(t *testing.T) {
	e := setup(t)
	e.s.approve = true
	anon := http.DefaultClient
	img := pngOf(picture(900, 600))

	c, b := e.post(map[string]string{"body": "a sunny field", "captcha": "000"}, img)
	e.want(400, c, b)
	c, b = e.post(map[string]string{"subject": "a sunny field"}, nil)
	e.want(400, c, b) // neither image nor text
	c, b = e.post(map[string]string{"body": "a sunny field"}, img, "Sec-Fetch-Site", "cross-site")
	e.want(403, c, b)
	c, b = e.post(map[string]string{"body": "a sunny field"}, []byte("<?php evil(); ?>"))
	e.want(400, c, b)
	c, b = e.post(map[string]string{"body": "a sunny field"}, append([]byte("<svg xmlns='http://www.w3.org/2000/svg'>"), 0))
	e.want(400, c, b)
	c, b = e.post(map[string]string{"body": "a sunny field"}, make([]byte, 5<<20))
	e.want(413, c, b)

	c, b = e.post(map[string]string{"subject": "zz-opener", "body": "<b>hi</b> everyone", "name": "k#pw"}, append(img, "<?php SECRET"...))
	e.want(202, c, b)
	ps, _ := e.s.st.query("")
	if len(ps) != 1 {
		t.Fatal("expected only the good post, got", len(ps))
	}
	op := ps[0]
	t.Logf("sky/grass scores: gore=%.4f porn=%.4f", op.Gore, op.Porn)
	pic := "/img/" + op.File + ".jpg"

	// Nothing pending is visible to the public.
	if _, b := e.get(anon, e.pub.URL+"/"); strings.Contains(b, "zz-opener") {
		t.Error("pending thread is on the index")
	}
	for _, p := range []string{pic, "/thread/1", "/post/1"} {
		if c, _ := e.get(anon, e.pub.URL+p); c != 404 {
			t.Error("pending visible at", p, c)
		}
	}
	// Admin needs a login, and isn't on the public port.
	if c, _ := e.get(e.admin, e.adm.URL+pic); c != 401 {
		t.Error("admin image without login", c)
	}
	if c, _ := e.get(anon, e.pub.URL+"/login"); c != 404 {
		t.Error("login on the public port", c)
	}
	req, _ := http.NewRequest("GET", e.adm.URL+"/", nil)
	req.Host = "evil.example"
	if r, _ := anon.Do(req); r.StatusCode != 421 {
		t.Error("admin accepted a foreign Host", r.StatusCode)
	}
	e.login()
	if c, b := e.get(e.admin, e.adm.URL+"/"); c != 200 || !strings.Contains(b, "zz-opener") {
		t.Error("not in admin queue", c)
	}
	e.act(1, "approve")

	_, b = e.get(anon, e.pub.URL+"/thread/1")
	if !strings.Contains(b, "&lt;b&gt;hi") || strings.Contains(b, "<b>hi") || strings.Contains(b, "#pw") || !strings.Contains(b, op.Trip) {
		t.Error("bad thread page")
	}
	c, b = e.get(anon, e.pub.URL+pic)
	if c != 200 || strings.Contains(b, "SECRET") {
		t.Error("image missing or original bytes kept", c)
	}
	if _, f, err := image.Decode(strings.NewReader(b)); err != nil || f != "jpeg" {
		t.Error("not a jpeg", err)
	}

	// Replies: clean text goes live, links wait, refused words are dropped.
	c, b = e.post(map[string]string{"thread": "1", "body": ">>1\n>nice field there"}, nil)
	e.want(200, c, b)
	c, b = e.post(map[string]string{"thread": "1", "body": "https://example.com"}, nil)
	e.want(202, c, b)
	c, b = e.post(map[string]string{"thread": "1", "body": "pthc"}, nil)
	e.want(403, c, b)
	c, b = e.post(map[string]string{"thread": "99", "body": "hello everyone"}, nil)
	e.want(404, c, b)
	c, b = e.postLimited(map[string]string{"thread": "1", "body": "quick reply here"}, nil)
	e.want(200, c, b)
	c, b = e.postLimited(map[string]string{"thread": "1", "body": "again and again"}, nil)
	e.want(429, c, b)
	_, b = e.get(anon, e.pub.URL+"/thread/1")
	if !strings.Contains(b, `class="back" href="/post/2"`) || strings.Contains(b, "example.com") {
		t.Error("backlink missing or held link visible")
	}
	for _, p := range []string{"/", "/catalog", "/rules", "/report/2"} {
		if c, _ := e.get(anon, e.pub.URL+p); c != 200 {
			t.Error(p, c)
		}
	}

	// Three reports hide a post nobody has reviewed, not one an admin approved.
	for i := 0; i < 3; i++ {
		e.s.st.report(2, fmt.Sprint(i), fmt.Sprint(i), "spam")
		e.s.st.report(1, fmt.Sprint(i), fmt.Sprint(i), "spam")
	}
	if p, _ := e.s.st.one(2); p.Approved {
		t.Error("reports did not hide post")
	}
	if p, _ := e.s.st.one(1); !p.Approved {
		t.Error("reports hid a reviewed post")
	}
	e.act(2, "ban")
	c, b = e.post(map[string]string{"thread": "1", "body": "hello everyone"}, nil)
	e.want(403, c, b)
	e.s.st.db.Exec("DELETE FROM bans")

	// Deleting the thread removes replies and files.
	e.act(1, "delete")
	if n, _ := e.s.st.num("SELECT COUNT(*) FROM posts"); n != 0 {
		t.Error("replies left", n)
	}
	if f, _ := os.ReadDir(e.s.st.img); len(f) != 0 {
		t.Error("files left", len(f))
	}
}

func TestImageRefusalAndFailClosed(t *testing.T) {
	e := setup(t)
	img := pngOf(picture(300, 300))
	e.s.refuse = 0 // everything counts as unsafe
	c, b := e.post(map[string]string{"body": "a sunny field"}, img)
	e.want(403, c, b)
	e.s.refuse = 0.7
	e.s.maxDisk = 10
	c, b = e.post(map[string]string{"body": "a sunny field"}, img)
	e.want(400, c, b)
	e.s.maxDisk = 5000 << 20
	e.s.scan = &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, fmt.Errorf("scanner down")
	}}}
	c, b = e.post(map[string]string{"body": "a sunny field"}, img)
	e.want(400, c, b)
	if n, _ := e.s.st.num("SELECT COUNT(*) FROM posts"); n != 0 {
		t.Error("something was stored", n)
	}
	if f, _ := os.ReadDir(e.s.st.img); len(f) != 0 {
		t.Error("files written", len(f))
	}
}

func TestBombAndPrune(t *testing.T) {
	e := setup(t)
	bomb := pngOf(image.NewGray(image.Rect(0, 0, 7900, 7900)))
	c, b := e.post(map[string]string{"body": "a sunny field"}, bomb)
	e.want(400, c, b)
	if !strings.Contains(b, "dimensions") {
		t.Error("refused for the wrong reason")
	}
	for i := 0; i < maxThreads+3; i++ {
		if err := e.s.st.insert(&post{Approved: true, Created: int64(i + 1)}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := e.s.st.num("SELECT COUNT(*) FROM posts"); n != maxThreads {
		t.Error("threads after prune:", n)
	}
	if p, _ := e.s.st.one(1); p != nil {
		t.Error("oldest thread survived")
	}
}

func TestProxyIP(t *testing.T) {
	s := &server{secret: []byte("k"), proxy: "1"}
	ip := func(x string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("X-Forwarded-For", x)
		return s.ip(r)
	}
	if ip("6.6.6.6, 1.2.3.4") != ip("1.2.3.4") || ip("1.2.3.4") == ip("1.2.3.5") || ip("2001:db8::1") != ip("2001:db8::ffff") {
		t.Error("client address handling is wrong")
	}
}

const poster = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// trust is the key for this test's address and cookie.
func (e *env_) trust() string {
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: "zato_poster", Value: poster})
	return e.s.trustKey(httptest.NewRecorder(), r, e.me())
}

func (e *env_) me() string {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1"
	return e.s.ip(r)
}

// scene draws distinct shapes per seed, so each has its own fingerprint.
func scene(seed uint32, w, h int) *image.RGBA {
	var cells [36]uint8
	for i := range cells {
		seed = seed*1664525 + 1013904223
		cells[i] = uint8(seed >> 24)
	}
	m := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			v := cells[(y*6/h)*6+x*6/w]
			m.SetRGBA(x, y, color.RGBA{v, v / 2, 255 - v, 255})
		}
	}
	return m
}

func TestTrustAndBlockedImages(t *testing.T) {
	e := setup(t)
	e.login()
	for i := int64(1); i <= 3; i++ {
		c, b := e.post(map[string]string{"body": "a sunny field"}, pngOf(scene(uint32(i), 400, 300)))
		e.want(202, c, b)
		e.act(i, "approve")
		e.act(i, "approve") // twice must not count twice
		if ok, _ := e.s.st.trusted(e.trust()); ok != (i == 3) {
			t.Fatal("trusted after", i, "approvals:", ok)
		}
	}
	defer func(v float32) { unsure = v }(unsure)
	unsure = 0 // trusted, but the model isn't sure
	c, b := e.post(map[string]string{"thread": "1", "body": "a sunny field"}, pngOf(scene(6, 400, 300)))
	e.want(202, c, b)
	e.s.st.delete(4)
	e.s.st.db.Exec("UPDATE sqlite_sequence SET seq=3")
	unsure = 0.6 // these abstract pictures score about 0.2
	c, b = e.post(map[string]string{"body": "a sunny field"}, pngOf(scene(4, 400, 300)))
	e.want(200, c, b)

	e.act(4, "block")
	if ok, _ := e.s.st.trusted(e.trust()); ok {
		t.Error("still trusted after a blocked image")
	}
	var small bytes.Buffer
	jpeg.Encode(&small, flatten(scene(4, 400, 300), 200), &jpeg.Options{Quality: 40})
	for name, img := range map[string][]byte{
		"same": pngOf(scene(4, 400, 300)), "small jpeg": small.Bytes(), "rotated": pngOf(orient(scene(4, 400, 300), 6)), "mirrored": pngOf(orient(scene(4, 400, 300), 2)),
	} {
		c, b := e.post(map[string]string{"body": "a sunny field"}, img)
		if c != 403 || !strings.Contains(b, "removed before") {
			t.Error(name, "got past the block:", c)
		}
	}
	c, b = e.post(map[string]string{"body": "a sunny field"}, pngOf(scene(5, 400, 300)))
	e.want(202, c, b) // a different image is fine, but waits again

	list, _ := e.s.st.blockedImages()
	if len(list) != 1 {
		t.Fatal("blocked images:", len(list))
	}
	r, err := e.admin.PostForm(e.adm.URL+"/staff/unblock", url.Values{"print": {list[0].Print}})
	if err != nil || r.StatusCode != 200 {
		t.Fatal("unblock", err)
	}
	r.Body.Close()
	c, b = e.post(map[string]string{"body": "a sunny field"}, pngOf(scene(4, 400, 300)))
	e.want(202, c, b)

	// Images stored before fingerprints existed can still be blocked.
	e.s.st.db.Exec("UPDATE posts SET print='' WHERE id=1")
	e.act(1, "ban")
	if list, _ := e.s.st.blockedImages(); len(list) != 1 || list[0].Print == "" {
		t.Error("old image not blocked")
	}
}

func TestFingerprintsDiffer(t *testing.T) {
	n := 0
	var fps [][]string
	for i := uint32(0); i < 60; i++ {
		fps = append(fps, fingerprints(scene(i*7919+1, 200, 200)))
	}
	for i := range fps {
		for j := 0; j < i; j++ {
			for _, p := range fps[i] {
				if sameImage(fps[j][0], p) {
					n++
				}
			}
		}
	}
	if n > 0 {
		t.Error("different images matched", n, "times")
	}
	white, black := fingerprints(flatten(image.NewRGBA(image.Rect(0, 0, 50, 50)), 50)), fingerprints(image.NewRGBA(image.Rect(0, 0, 50, 50)))
	if sameImage(white[0], black[0]) || !sameImage(white[0], white[0]) {
		t.Error("blank images handled wrongly")
	}
}

func TestListedAddresses(t *testing.T) {
	e := setup(t)
	e.s.proxy = "1"
	img := pngOf(picture(300, 300))
	for _, f := range []string{"ip-tor.txt", "ip-vpn.txt", "ip-datacenter.txt", "ip-spam4.txt", "ip-spam6.txt"} {
		l, _ := readList(filepath.Join("lists", f))
		ip, _, _ := strings.Cut(l[len(l)/2], "/")
		c, b := e.post(map[string]string{"body": "a sunny field"}, img, "X-Forwarded-For", ip)
		if c != 403 || !strings.Contains(b, "VPNs") {
			t.Error(f, ip, c)
		}
	}
	c, b := e.post(map[string]string{"body": "a sunny field"}, img, "X-Forwarded-For", "garbage")
	e.want(403, c, b)
	c, b = e.post(map[string]string{"body": "a sunny field"}, img, "X-Forwarded-For", "192.0.2.7")
	e.want(202, c, b)
	e.login()
	e.act(1, "approve")
	l, _ := readList("lists/ip-tor.txt")
	c, b = e.post(map[string]string{"thread": "1", "body": "text is still fine"}, nil, "X-Forwarded-For", l[0])
	e.want(200, c, b)
	if _, err := loadIPs(t.TempDir()); err == nil {
		t.Error("ran without address lists")
	}
}

func TestEffort(t *testing.T) {
	for _, s := range []string{
		"thanks, that worked", ">>12\nI agree with this", "nooooooo way, really?", "what a lovely thread, I love it here",
		"is it raining in Dublin or is it just me", "strengths and rhythms, twelfths and catchphrases", "Dia dhuit, conas atá tú inniu?",
		"これはいいね", "for (int i = 0; i < n; i++) { sum += a[i]; }", "Szczęście, wszystkim dobrego dnia", "https://example.com/watch?v=dQw4w9WgXcQ this one",
		"no no no, that is not what I meant at all", "THE WORLD IS LOUD TODAY",
	} {
		if err := effort(s, 8); err != nil {
			t.Errorf("refused %q: %v", s, err)
		}
	}
	for _, s := range []string{
		"", "a", "lol", ">>1", ">>1 >>2 >>3 hi", "aaaaaaaaaaaaaaaaaaaaaa", "asdkjfhg qwrtpsdf", "sdfkjhsdfkjh", "spam spam spam spam spam spam spam spam spam",
		"!!!! ???? $$$$ %%%% ^^^^ &&&& **** (((( abcdefgh", "abababababababababababababab",
	} {
		if effort(s, 8) == nil {
			t.Errorf("allowed %q", s)
		}
	}
	if effort("", 0) != nil {
		t.Error("an image reply may have no text")
	}
	e := setup(t)
	e.s.st.insert(&post{Approved: true, Created: time.Now().Unix()}, nil, nil)
	c, b := e.post(map[string]string{"thread": "1", "body": "Buy my thing!"}, nil)
	e.want(200, c, b)
	c, b = e.post(map[string]string{"thread": "1", "body": "buy  my thing"}, nil)
	e.want(400, c, b)
}

func TestOldDatabase(t *testing.T) {
	dir := t.TempDir()
	st, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.insert(&post{Approved: true, Body: "keep me", Created: 1}, nil, nil)
	if _, err := st.db.Exec("ALTER TABLE posts DROP COLUMN print; ALTER TABLE posts DROP COLUMN locked; ALTER TABLE bans DROP COLUMN note; INSERT INTO bans VALUES ('abc', 9999999999); DROP TABLE trust; DROP TABLE blocked_images"); err != nil {
		t.Fatal(err)
	}
	st.db.Close()
	for i := 0; i < 2; i++ {
		if st, err = openStore(dir); err != nil {
			t.Fatal(err)
		}
		if p, err := st.one(1); err != nil || p == nil || p.Body != "keep me" {
			t.Fatal("post lost in upgrade", err)
		}
		if b, err := st.bans(); err != nil || len(b) != 1 {
			t.Fatal("ban lost in upgrade", err)
		}
		st.db.Close()
	}
}

func TestTextThreadAndTripcodes(t *testing.T) {
	e := setup(t)
	c, b := e.post(map[string]string{"body": "a thread with no picture"}, nil)
	e.want(200, c, b)
	if _, b := e.get(http.DefaultClient, e.pub.URL+"/"); !strings.Contains(b, "a thread with no picture") {
		t.Error("text thread not on the index")
	}
	if c, b := e.get(http.DefaultClient, e.pub.URL+"/catalog"); c != 200 || !strings.Contains(b, "a thread with no picture") {
		t.Error("text thread not in the catalog")
	}
	c, b = e.post(map[string]string{"body": "short"}, nil)
	e.want(400, c, b)

	trip := func(i int, name string) string {
		c, b := e.post(map[string]string{"thread": "1", "name": name, "body": fmt.Sprint("tripcode test number ", i)}, nil)
		e.want(200, c, b)
		ps, _ := e.s.st.query("ORDER BY id DESC LIMIT 1")
		if strings.Contains(ps[0].Name, "hunter") || strings.ContainsAny(ps[0].Name, "!#\uff01") {
			t.Error("password or fake tripcode in name:", ps[0].Name)
		}
		return ps[0].Trip
	}
	secure, again, plain, other := trip(1, "k##hunter22"), trip(2, "##hunter22"), trip(3, "k#hunter22"), trip(4, "k##hunter23")
	if len(secure) != 18 || !strings.HasPrefix(secure, "!!") || secure != again || secure == other {
		t.Error("secure tripcodes:", secure, again, other)
	}
	if len(plain) != 11 || plain[1:] == secure[2:12] {
		t.Error("plain tripcode:", plain)
	}
	if trip(5, "k##") != "" || trip(6, "k#") != "" || trip(7, "k !!fake") != "" || trip(9, "k \uff01\uff01fake") != "" {
		t.Error("empty password made a tripcode")
	}
	e.s.secret = []byte("another server's key")
	if trip(8, "k##hunter22") == secure {
		t.Error("tripcode does not depend on the server key")
	}
}

func TestBanList(t *testing.T) {
	e := setup(t)
	e.login()
	c, b := e.post(map[string]string{"body": "a very <rude> thread"}, nil)
	e.want(200, c, b)
	e.act(1, "ban")
	_, b = e.get(e.admin, e.adm.URL+"/")
	if !strings.Contains(b, "No.1 Anonymous: a very &lt;rude&gt; thread") || !strings.Contains(b, e.me()[:8]) {
		t.Error("ban missing from the admin page")
	}
	c, b = e.post(map[string]string{"body": "let me back in please"}, nil)
	e.want(403, c, b)
	if r, _ := http.PostForm(e.adm.URL+"/staff/unban", url.Values{"ip": {e.me()}}); r.StatusCode != 401 {
		t.Error("unban without login:", r.StatusCode)
	}
	r, err := e.admin.PostForm(e.adm.URL+"/staff/unban", url.Values{"ip": {e.me()}})
	if err != nil || r.StatusCode != 200 {
		t.Fatal("unban", err)
	}
	r.Body.Close()
	c, b = e.post(map[string]string{"body": "thanks for the second chance"}, nil)
	e.want(200, c, b)
}

func TestCloudflareCachingAndLimits(t *testing.T) {
	e := setup(t)
	e.login()
	img := pngOf(picture(300, 300))
	c, b := e.post(map[string]string{"body": "a sunny field"}, img)
	e.want(202, c, b)
	pic := "/img/" + func() string { p, _ := e.s.st.one(1); return p.File }() + ".jpg"
	cache := func(u string) string {
		r, err := e.admin.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return fmt.Sprint(r.StatusCode, " ", r.Header.Get("Cache-Control"))
	}
	if got := cache(e.pub.URL + pic); got != "404 no-store" {
		t.Error("pending image:", got)
	}
	e.act(1, "approve")
	for u, want := range map[string]string{e.pub.URL + pic: "200 public, max-age=300", e.adm.URL + "/staff" + pic: "200 no-store", e.pub.URL + "/": "200 no-store, no-transform"} {
		if got := cache(u); got != want {
			t.Error(u, got)
		}
	}

	// Only Cloudflare's own header counts, and a missing address stops posting.
	e.s.proxy = "cloudflare"
	text := map[string]string{"thread": "1", "body": "hello from somewhere"}
	for _, h := range [][]string{nil, {"X-Forwarded-For", "192.0.2.1"}, {"CF-Connecting-IP", "127.0.0.1"}, {"CF-Connecting-IP", "10.0.0.4"}} {
		if c, _ := e.post(text, nil, h...); c != 403 {
			t.Error("posted without a real address:", h, c)
		}
	}
	c, b = e.post(text, nil, "CF-Connecting-IP", "192.0.2.1", "X-Forwarded-For", "192.0.2.99")
	e.want(200, c, b)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("CF-Connecting-IP", "192.0.2.1")
	if p, _ := e.s.st.one(2); p.IP != e.s.ip(r) {
		t.Error("wrong address used")
	}

	// One reader runs out of page loads without affecting another.
	get := func(ip string) int {
		req, _ := http.NewRequest("GET", e.pub.URL+"/catalog", nil)
		req.Header.Set("CF-Connecting-IP", ip)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	e.s.gate = newGate()
	for i := 0; i < pagesPerMinute; i++ {
		if c := get("192.0.2.1"); c != 200 {
			t.Fatal("limited too early at", i, c)
		}
	}
	if a, b := get("192.0.2.1"), get("192.0.2.2"); a != 429 || b != 200 {
		t.Error("page limit:", a, b)
	}
	for i := 0; i < cap(e.s.gate.slots); i++ {
		e.s.gate.slots <- struct{}{}
	}
	if c := get("192.0.2.3"); c != 503 {
		t.Error("overload:", c)
	}
}

func TestReplyLimit(t *testing.T) {
	e := setup(t)
	now := time.Now().Unix()
	e.s.st.insert(&post{Approved: true, Created: now}, nil, nil)
	for i := 0; i < replyLimit-1; i++ {
		if err := e.s.st.insert(&post{Thread: 1, Approved: true, Created: now}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	c, b := e.post(map[string]string{"thread": "1", "body": "the very last reply"}, nil)
	e.want(200, c, b)
	c, b = e.post(map[string]string{"thread": "1", "body": "one reply too many"}, nil)
	e.want(403, c, b)
	// Age alone never deletes a live post.
	e.s.st.db.Exec("UPDATE posts SET created_at=1")
	e.s.st.housekeeping()
	if n, _ := e.s.st.num("SELECT COUNT(*) FROM posts"); n != replyLimit+1 {
		t.Error("posts after a long time:", n)
	}
}

func TestTwoFactor(t *testing.T) {
	// RFC 6238 test vectors, last six digits.
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 20000000000: "353130"} {
		if got := totpCode([]byte("12345678901234567890"), at/30); got != want {
			t.Error(at, got)
		}
	}
	e := setup(t)
	e.s.totp = []byte("12345678901234567890")
	try := func(pw, code string) int {
		e.s.lim, e.s.fixed = limiter{}, limiter{}
		r, err := (&http.Client{}).PostForm(e.adm.URL+"/login", url.Values{"password": {pw}, "code": {code}})
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if len(r.Request.Header["Cookie"]) == 0 && r.StatusCode == 401 {
			return 200 // logged in, then redirected without a cookie jar
		}
		return r.StatusCode
	}
	good, pw := totpCode(e.s.totp, time.Now().Unix()/30), "correct horse battery"
	old := totpCode(e.s.totp, time.Now().Unix()/30-10)
	for _, c := range []struct {
		pw, code string
		want     int
	}{{pw, "", 403}, {pw, old, 403}, {"wrong password", good, 403}, {pw, good, 200}, {pw, good, 403}} {
		if got := try(c.pw, c.code); got != c.want {
			t.Errorf("password %q code %q: %d, want %d", c.pw, c.code, got, c.want)
		}
	}
	if _, b := e.get(http.DefaultClient, e.adm.URL+"/"); !strings.Contains(b, `name="code"`) {
		t.Error("login page has no code field")
	}
}

func TestLock(t *testing.T) {
	e := setup(t)
	e.login()
	anon := http.DefaultClient
	img := pngOf(scene(9, 400, 300))
	c, b := e.post(map[string]string{"body": "thread for locking"}, nil)
	e.want(200, c, b)
	c, b = e.post(map[string]string{"thread": "1", "body": "zz-bad-reply"}, img)
	e.want(202, c, b)
	e.act(2, "approve")
	p, _ := e.s.st.one(2)
	pic := "/img/" + p.File + ".jpg"
	if c, _ := e.get(anon, e.pub.URL+pic); c != 200 {
		t.Fatal("image not live before the lock", c)
	}

	// Only staff can lock.
	for _, u := range []string{e.pub.URL, e.adm.URL} {
		r, err := (&http.Client{}).PostForm(u+"/staff/act/2", url.Values{"do": {"lock"}})
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if p, _ := e.s.st.one(2); p.Locked {
			t.Fatal("locked without logging in through", u)
		}
	}

	e.act(2, "lock")
	for _, u := range []string{e.pub.URL + pic, e.pub.URL + "/post/2", e.adm.URL + "/staff" + pic} {
		if c, _ := e.get(e.admin, u); c != 404 {
			t.Error("still reachable:", u, c)
		}
	}
	if _, b := e.get(anon, e.pub.URL+"/thread/1"); strings.Contains(b, "zz-bad-reply") {
		t.Error("locked reply still in its thread")
	}
	if _, b := e.get(e.admin, e.adm.URL+"/"); !strings.Contains(b, p.File+".jpg<br>") || !strings.Contains(b, p.IP) || strings.Contains(b, `src="/staff`+pic) {
		t.Error("admin page lacks the details or shows the image")
	}
	c, b = e.post(map[string]string{"thread": "1", "body": "am I still here?"}, nil)
	e.want(403, c, b) // banned
	e.s.st.db.Exec("DELETE FROM bans")
	c, b = e.post(map[string]string{"thread": "1", "body": "same image again"}, img)
	e.want(403, c, b) // image blocked

	// Time, deleting the thread and the thread limit all leave it alone.
	e.s.st.db.Exec("UPDATE posts SET created_at=1, bumped_at=1")
	e.s.st.housekeeping()
	if err := e.s.st.delete(1); err != errLocked {
		t.Error("deleted a thread holding a locked reply:", err)
	}
	for i := 0; i < maxThreads+2; i++ {
		if err := e.s.st.insert(&post{Approved: true, Created: time.Now().Unix()}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	now, _ := e.s.st.one(2)
	if now == nil || now.IP != p.IP || !now.Locked {
		t.Fatal("locked post was changed or lost")
	}
	if _, err := os.Stat(filepath.Join(e.s.st.img, p.File+".jpg")); err != nil {
		t.Error("locked image file is gone")
	}
	if c, _ := e.get(anon, e.pub.URL+"/thread/1"); c != 404 {
		t.Error("pruned thread still public", c)
	}

	// Three reports do the same, without a ban; unlocking restores the post.
	for i := 0; i < 3; i++ {
		e.s.st.report(50, fmt.Sprint(i), fmt.Sprint(i), "illegal")
	}
	if p, _ := e.s.st.one(50); !p.Locked || p.Approved {
		t.Error("three reports did not lock")
	}
	if l, _ := e.s.st.bans(); len(l) != 0 {
		t.Error("reports banned someone")
	}
	e.act(50, "approve")
	if p, _ := e.s.st.one(50); p.Locked || !p.Approved {
		t.Error("unlock failed")
	}
	e.act(2, "delete")
	if p, _ := e.s.st.one(2); p != nil {
		t.Error("could not delete for good")
	}
}
