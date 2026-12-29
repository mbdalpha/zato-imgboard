package main

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  thread_id INTEGER REFERENCES posts(id) ON DELETE CASCADE, -- NULL = thread opener
  name TEXT NOT NULL, trip TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
  sage INTEGER NOT NULL,
  file TEXT NOT NULL, w INTEGER NOT NULL, h INTEGER NOT NULL, bytes INTEGER NOT NULL,
  gore REAL NOT NULL, porn REAL NOT NULL,
  ip_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  bumped_at INTEGER NOT NULL,
  approved INTEGER NOT NULL,
  reviewed INTEGER NOT NULL DEFAULT 0, -- a human has looked at it
  why TEXT NOT NULL,
  print TEXT NOT NULL DEFAULT '',
  locked INTEGER NOT NULL DEFAULT 0, -- hidden from everyone and kept as it is
  trust_key TEXT NOT NULL DEFAULT '', -- address and browser that posted an image
  reports_hid INTEGER NOT NULL DEFAULT 0 -- when reports locked it
);
CREATE TABLE IF NOT EXISTS blocked_images (print TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS trust (ip_hash TEXT PRIMARY KEY, approved INTEGER NOT NULL, last_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS posts_thread ON posts(thread_id, id);
CREATE INDEX IF NOT EXISTS posts_bump ON posts(bumped_at) WHERE thread_id IS NULL;
CREATE INDEX IF NOT EXISTS posts_file ON posts(file) WHERE file <> '';
CREATE TABLE IF NOT EXISTS reports (
  post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  ip_hash TEXT NOT NULL, reason TEXT NOT NULL, created_at INTEGER NOT NULL, net TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (post_id, ip_hash)
);
CREATE TABLE IF NOT EXISTS bans (ip_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS jannies (nick TEXT PRIMARY KEY, pass TEXT NOT NULL, totp BLOB NOT NULL,
  last_step INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS admin_code (id INTEGER PRIMARY KEY CHECK (id=1), last_step INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS staff_log (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, who TEXT NOT NULL, what TEXT NOT NULL);
`

const (
	maxThreads  = 100 // a new thread past this deletes the least recently bumped one
	replyLimit  = 250 // then the thread is full and sinks
	maxPending  = 300
	pendingEach = 3 // waiting images per address
	hideReports = 3
	hidesHourly = 10 // reports can hide this many posts an hour, the rest wait for staff
	trustAfter  = 3  // approved images before an address skips the queue
)

type post struct {
	ID, Thread                int64 // Thread is 0 for an opener
	Name, Trip, Subject, Body string
	Sage                      bool
	File                      string
	W, H                      int
	Bytes                     int64
	Gore, Porn                float64
	IP                        string
	Created                   int64
	Approved, Reviewed        bool
	Locked                    bool
	Why, Print                string
	Trust                     string // key that earns or has trust, see trustKey
}

type store struct {
	db  *sql.DB
	img string
}

func openStore(dir string) (*store, error) {
	img := filepath.Join(dir, "img")
	if err := os.MkdirAll(img, 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "zato.db")+
		"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=secure_delete(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // never run a query while iterating another
	if _, err = db.Exec(schema); err != nil {
		return nil, err
	}
	s := &store{db, img}
	for _, c := range [][3]string{{"posts", "print", "TEXT NOT NULL DEFAULT ''"}, {"bans", "note", "TEXT NOT NULL DEFAULT ''"}, {"posts", "locked", "INTEGER NOT NULL DEFAULT 0"},
		{"posts", "trust_key", "TEXT NOT NULL DEFAULT ''"}, {"posts", "reports_hid", "INTEGER NOT NULL DEFAULT 0"}, {"reports", "net", "TEXT NOT NULL DEFAULT ''"}} { // columns added since the first version
		n, err := s.num("SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?", c[0], c[1])
		if err != nil {
			return nil, err
		}
		if n == 0 {
			if _, err := db.Exec("ALTER TABLE " + c[0] + " ADD COLUMN " + c[1] + " " + c[2]); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

const cols = `id, COALESCE(thread_id,0), name, trip, subject, body, sage, file, w, h, bytes, gore, porn, ip_hash, created_at, approved, reviewed, why, print, locked, trust_key`

func (s *store) query(where string, args ...any) ([]post, error) {
	rows, err := s.db.Query("SELECT "+cols+" FROM posts "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []post
	for rows.Next() {
		var p post
		if err := rows.Scan(&p.ID, &p.Thread, &p.Name, &p.Trip, &p.Subject, &p.Body, &p.Sage, &p.File, &p.W, &p.H,
			&p.Bytes, &p.Gore, &p.Porn, &p.IP, &p.Created, &p.Approved, &p.Reviewed, &p.Why, &p.Print, &p.Locked, &p.Trust); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *store) one(id int64) (*post, error) {
	p, err := s.query("WHERE id=?", id)
	if err != nil || len(p) == 0 {
		return nil, err
	}
	return &p[0], nil
}

func (s *store) num(q string, args ...any) (int64, error) {
	var n int64
	err := s.db.QueryRow(q, args...).Scan(&n)
	return n, err
}

var errFull = errors.New("the board is full right now, try later")

func (s *store) hasRoom(extra, limit int64) error {
	used, err := s.num("SELECT COALESCE(SUM(bytes),0) FROM posts")
	if err != nil {
		return err
	}
	if used+extra > limit {
		return errFull
	}
	return nil
}

func (s *store) insert(p *post, image, thumb []byte) error {
	if !p.Approved {
		n, err := s.num("SELECT COUNT(*) FROM posts WHERE approved=0 AND locked=0")
		if err != nil {
			return err
		}
		if n >= maxPending {
			return errors.New("the approval queue is full, try later")
		}
	}
	if p.File != "" {
		if err := os.WriteFile(filepath.Join(s.img, p.File+".jpg"), image, 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(s.img, p.File+"s.jpg"), thumb, 0o600); err != nil {
			s.rm(p.File)
			return err
		}
	}
	var thread any
	if p.Thread != 0 {
		thread = p.Thread
	}
	r, err := s.db.Exec(`INSERT INTO posts (thread_id,name,trip,subject,body,sage,file,w,h,bytes,gore,porn,ip_hash,created_at,bumped_at,approved,why,print,trust_key)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, thread, p.Name, p.Trip, p.Subject, p.Body, p.Sage, p.File, p.W, p.H,
		p.Bytes, p.Gore, p.Porn, p.IP, p.Created, p.Created, p.Approved, p.Why, p.Print, p.Trust)
	if err != nil {
		s.rm(p.File)
		return err
	}
	if p.ID, err = r.LastInsertId(); err != nil {
		return err
	}
	if p.Approved {
		return s.published(p)
	}
	return nil
}

// published bumps the thread, or prunes old threads when a new one goes live.
func (s *store) published(p *post) error {
	if p.Thread != 0 {
		if p.Sage {
			return nil
		}
		_, err := s.db.Exec("UPDATE posts SET bumped_at=? WHERE id=?", time.Now().Unix(), p.Thread)
		return err
	}
	if _, err := s.db.Exec("UPDATE posts SET bumped_at=? WHERE id=?", time.Now().Unix(), p.ID); err != nil {
		return err
	}
	old, err := s.query("WHERE thread_id IS NULL AND approved=1 ORDER BY bumped_at DESC, id DESC LIMIT -1 OFFSET ?", maxThreads)
	if err != nil {
		return err
	}
	for _, o := range old {
		err := s.delete(o.ID)
		if errors.Is(err, errLocked) { // off the board, but nothing in it is lost
			_, err = s.db.Exec("UPDATE posts SET approved=0, locked=1, why='old thread kept because it has a locked reply' WHERE id=?", o.ID)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *store) approve(id int64) error {
	p, err := s.one(id)
	if err != nil || p == nil {
		return err
	}
	if _, err := s.db.Exec("UPDATE posts SET approved=1, reviewed=1, locked=0 WHERE id=?", id); err != nil {
		return err
	}
	if _, err := s.db.Exec("DELETE FROM reports WHERE post_id=?", id); err != nil {
		return err
	}
	if p.Approved || p.Reviewed {
		return nil
	}
	if p.File != "" && p.Trust != "" {
		if _, err := s.db.Exec(`INSERT INTO trust VALUES (?,1,?) ON CONFLICT(ip_hash) DO UPDATE SET approved=approved+1, last_at=excluded.last_at`,
			p.Trust, time.Now().Unix()); err != nil {
			return err
		}
	}
	return s.published(p)
}

func (s *store) rm(file string) {
	if file != "" {
		os.Remove(filepath.Join(s.img, file+".jpg"))
		os.Remove(filepath.Join(s.img, file+"s.jpg"))
	}
}

// lock hides a post, and its replies if it opens a thread, without changing or
// deleting anything. Locked posts are skipped by every kind of cleanup.
func (s *store) lock(id int64, why string) error {
	_, err := s.db.Exec("UPDATE posts SET approved=0, locked=1, why=? WHERE id=?", why, id)
	return err
}

var errLocked = errors.New("a reply in that thread is locked. deal with the locked reply first, so it isn't lost")

// delete removes a post and its files. A thread with locked replies is refused.
func (s *store) delete(id int64) error {
	n, err := s.num("SELECT COUNT(*) FROM posts WHERE thread_id=? AND locked=1", id)
	if err != nil {
		return err
	}
	if n > 0 {
		return errLocked
	}
	ps, err := s.query("WHERE id=? OR thread_id=?", id, id)
	if err != nil {
		return err
	}
	if _, err := s.db.Exec("DELETE FROM posts WHERE id=?", id); err != nil {
		return err
	}
	for _, p := range ps {
		s.rm(p.File)
	}
	return nil
}

// report counts networks, not addresses, because one person can hold thousands of
// IPv6 addresses. The hourly cap keeps false reports from emptying the board.
func (s *store) report(id int64, ip, net, reason string) error {
	now := time.Now().Unix()
	if _, err := s.db.Exec("INSERT OR IGNORE INTO reports (post_id,ip_hash,reason,created_at,net) VALUES (?,?,?,?,?)", id, ip, reason, now, net); err != nil {
		return err
	}
	_, err := s.db.Exec(`UPDATE posts SET approved=0, locked=1, why='3 reports', reports_hid=? WHERE id=? AND reviewed=0 AND locked=0 AND
		(SELECT COUNT(DISTINCT net) FROM reports WHERE post_id=?) >= ? AND
		(SELECT COUNT(*) FROM posts WHERE reports_hid>?) < ?`, now, id, id, hideReports, now-3600, hidesHourly)
	return err
}

func (s *store) banned(ip string) (bool, error) {
	n, err := s.num("SELECT COUNT(*) FROM bans WHERE ip_hash=? AND expires_at>?", ip, time.Now().Unix())
	return n > 0, err
}

func (s *store) trusted(key string) (bool, error) {
	n, err := s.num("SELECT COUNT(*) FROM trust WHERE ip_hash=? AND approved>=?", key, trustAfter)
	return n > 0, err
}

func (s *store) distrust(key string) error {
	_, err := s.db.Exec("DELETE FROM trust WHERE ip_hash=?", key)
	return err
}

type blockedImage struct {
	Print string
	Date  string
}

func (s *store) blockedImages() ([]blockedImage, error) {
	rows, err := s.db.Query("SELECT print, created_at FROM blocked_images ORDER BY created_at DESC, print")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []blockedImage
	for rows.Next() {
		var b blockedImage
		var at int64
		if err := rows.Scan(&b.Print, &at); err != nil {
			return nil, err
		}
		b.Date = time.Unix(at, 0).UTC().Format("2006-01-02 15:04")
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *store) imageBlocked(prints []string) (bool, error) {
	list, err := s.blockedImages()
	if err != nil {
		return false, err
	}
	for _, b := range list {
		for _, p := range prints {
			if sameImage(b.Print, p) {
				return true, nil
			}
		}
	}
	return false, nil
}

// repeated reports whether the same words were posted in the last day.
func (s *store) repeated(body string) (bool, error) {
	ps, err := s.query("WHERE body<>'' AND created_at>? ORDER BY id DESC LIMIT 300", time.Now().Unix()-86400)
	if err != nil {
		return false, err
	}
	w := words(clean(body))
	for _, p := range ps {
		if words(clean(p.Body)) == w {
			return true, nil
		}
	}
	return false, nil
}

type ban struct{ IP, Short, Until, Note string }

func (s *store) bans() ([]ban, error) {
	rows, err := s.db.Query("SELECT ip_hash, expires_at, note FROM bans WHERE expires_at>? ORDER BY expires_at DESC, ip_hash", time.Now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ban
	for rows.Next() {
		var b ban
		var until int64
		if err := rows.Scan(&b.IP, &until, &b.Note); err != nil {
			return nil, err
		}
		b.Short = b.IP[:min(8, len(b.IP))]
		b.Until = time.Unix(until, 0).UTC().Format("2006-01-02 15:04")
		out = append(out, b)
	}
	return out, rows.Err()
}

// housekeeping drops stale queue items and forgets who posted after 30 days.
func (s *store) housekeeping() error {
	now := time.Now().Unix()
	stale, err := s.query("WHERE approved=0 AND locked=0 AND created_at<? AND id NOT IN (SELECT post_id FROM reports)", now-7*86400)
	if err != nil {
		return err
	}
	for _, p := range stale {
		if err := s.delete(p.ID); err != nil {
			return err
		}
	}
	if _, err := s.db.Exec("UPDATE posts SET ip_hash='', trust_key='' WHERE ip_hash<>'' AND locked=0 AND created_at<?", now-30*86400); err != nil {
		return err
	}
	if _, err := s.db.Exec("DELETE FROM reports WHERE created_at<? AND post_id NOT IN (SELECT id FROM posts WHERE locked=1)", now-30*86400); err != nil {
		return err
	}
	if _, err := s.db.Exec("DELETE FROM trust WHERE last_at<?", now-30*86400); err != nil {
		return err
	}
	if _, err := s.db.Exec("DELETE FROM staff_log WHERE at<?", now-90*86400); err != nil {
		return err
	}
	_, err = s.db.Exec("DELETE FROM bans WHERE expires_at<?", now)
	return err
}
