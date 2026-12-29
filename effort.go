package main

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
)

var quoteOnly = regexp.MustCompile(`>>\d+`)

const vowels = "aeiouy"

// effort turns away posts that are too short or look like nonsense. need is
// the fewest letters the text must have; 0 skips the length check.
func effort(text string, need int) error {
	text = strings.ToLower(quoteOnly.ReplaceAllString(text, " "))
	letters, visible, run := 0, 0, 0
	distinct := map[rune]bool{}
	var last rune
	for _, r := range text {
		if unicode.IsSpace(r) {
			run, last = 0, r
			continue
		}
		visible++
		if r == last {
			run++
		} else {
			run, last = 1, r
		}
		if run > 12 {
			return errors.New("too much of the same character in a row")
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			distinct[r] = true
			letters++
			if r >= 0x2E80 {
				letters += 2 // a Chinese, Japanese or Korean character says more than a letter
			}
		}
	}
	if letters < need {
		return errors.New("that's too short, write a bit more")
	}
	if visible >= 30 && letters*10 < visible*3 {
		return errors.New("that's mostly symbols, write some words")
	}
	if letters >= 24 && len(distinct) < 6 {
		return errors.New("that looks like nonsense")
	}

	ws := strings.Fields(words(text))
	count := map[string]int{}
	long, mashed := 0, 0
	for _, w := range ws {
		count[w]++
		cons, worst, latin := 0, 0, true
		for _, r := range w {
			if r < 'a' || r > 'z' {
				latin = false
				break
			}
			if strings.ContainsRune(vowels, r) {
				cons = 0
			} else if cons++; cons > worst {
				worst = cons
			}
		}
		if latin && len(w) >= 6 {
			long++
			if worst >= 6 { // "catchphrase" has six, "strengths" five
				mashed++
			}
		}
	}
	if len(ws) >= 8 && len(count)*3 < len(ws) {
		return errors.New("that repeats itself too much")
	}
	if mashed > 0 && mashed*2 > long && mashed*3 >= len(ws) {
		return errors.New("that looks like keyboard mashing")
	}
	return nil
}
