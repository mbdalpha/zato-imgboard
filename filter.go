package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

type verdict int

const (
	allow verdict = iota
	hold          // needs approval when ZATO_APPROVE=1, otherwise live
	refuse
)

type filter struct {
	refuse, hold []string
	domains      map[string]struct{}
}

var leet = strings.NewReplacer("0", "o", "1", "i", "3", "e", "4", "a", "5", "s", "7", "t", "@", "a", "$", "s", "!", "i")

// clean undoes the usual disguises: full-width letters, accents, invisible characters.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return unicode.ToLower(r)
	}, norm.NFKD.String(s))
}

// words returns " w1 w2 w3 " with runs of single letters ("b a d") joined.
func words(s string) string {
	f := strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	var out []string
	for i := 0; i < len(f); {
		j := i
		for j < len(f) && len([]rune(f[j])) == 1 {
			j++
		}
		if j-i >= 3 {
			out = append(out, strings.Join(f[i:j], ""))
			i = j
			continue
		}
		out = append(out, f[i])
		i++
	}
	return " " + strings.Join(out, " ") + " "
}

func readList(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, strings.ToLower(l))
		}
	}
	return out, sc.Err()
}

// loadFilter fails if any list is missing, so the board never runs unfiltered.
func loadFilter(lists, config string) (*filter, error) {
	f := &filter{domains: map[string]struct{}{}}
	ok, err := readList(filepath.Join(config, "allow.txt"))
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	for _, w := range ok {
		allowed[words(clean(w))] = true
	}
	load := func(path string, dst *[]string) error {
		l, err := readList(path)
		if err != nil {
			return err
		}
		if len(l) == 0 {
			return fmt.Errorf("%s is empty", path)
		}
		for _, w := range l {
			if n := words(clean(w)); strings.TrimSpace(n) != "" && !allowed[n] {
				*dst = append(*dst, n)
			}
		}
		return nil
	}
	if err := load(filepath.Join(config, "refuse.txt"), &f.refuse); err != nil {
		return nil, err
	}
	if err := load(filepath.Join(lists, "words.txt"), &f.hold); err != nil {
		return nil, err
	}
	for _, p := range []string{filepath.Join(lists, "threats.txt"), filepath.Join(lists, "nsfw.txt"),
		filepath.Join(lists, "shorteners.txt"), filepath.Join(config, "domains.txt")} {
		l, err := readList(p)
		if err != nil {
			return nil, err
		}
		if len(l) == 0 {
			return nil, fmt.Errorf("%s is empty", p)
		}
		for _, d := range l {
			f.domains[d] = struct{}{}
		}
	}
	return f, nil
}

var (
	dotTrick = regexp.MustCompile(`\s*[\[({]\s*(?:\.|dot)\s*[\])}]\s*`)
	domainRe = regexp.MustCompile(`(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]{1,62}`)
	linkRe   = regexp.MustCompile(`[a-z]{2,10}\s*:\s*//|www\.|magnet:`)
)

func (f *filter) blockedDomain(host string) bool {
	for {
		if _, bad := f.domains[host]; bad {
			return true
		}
		_, rest, ok := strings.Cut(host, ".")
		if !ok {
			return false
		}
		host = rest
	}
}

func (f *filter) check(text string) (verdict, string) {
	c := clean(text)
	forms := []string{words(c), words(leet.Replace(c))}
	for _, w := range f.refuse {
		for _, t := range forms {
			if strings.Contains(t, w) {
				return refuse, "blocked word"
			}
		}
	}
	urls := dotTrick.ReplaceAllString(c, ".")
	for _, d := range domainRe.FindAllString(urls, -1) {
		if f.blockedDomain(d) {
			return refuse, "blocked site"
		}
	}
	if linkRe.MatchString(urls) {
		return hold, "contains a link"
	}
	for _, w := range f.hold {
		for _, t := range forms {
			if strings.Contains(t, w) {
				return hold, "word list: " + strings.TrimSpace(w)
			}
		}
	}
	return allow, ""
}
