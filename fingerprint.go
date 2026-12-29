package main

import (
	"crypto/sha256"
	"encoding/hex"
	"image"
	"math"
	"math/bits"
	"slices"

	"golang.org/x/image/draw"
)

// A fingerprint is 256 bits describing an image's coarse shapes, built the way
// Meta's PDQ is (64x64 brightness, 16x16 low frequencies, median split). It is
// not bit-compatible with PDQ, so it can't be compared with outside PDQ lists.
const (
	fpSide  = 64
	fpFreq  = 16
	fpMatch = 31 // bits that may differ, the threshold PDQ recommends
)

type grid [fpSide][fpSide]float64

var dct = func() (d [fpFreq][fpSide]float64) {
	for i := range d {
		for j := range d[i] {
			d[i][j] = math.Sqrt(2.0/fpSide) * math.Cos(math.Pi/2/fpSide*float64(i+1)*float64(2*j+1))
		}
	}
	return
}()

func (g *grid) hash() (string, bool) {
	var half [fpFreq][fpSide]float64
	for i := range half {
		for x := 0; x < fpSide; x++ {
			for y := 0; y < fpSide; y++ {
				half[i][x] += dct[i][y] * g[y][x]
			}
		}
	}
	var c []float64
	energy := 0.0
	for i := range half {
		for j := 0; j < fpFreq; j++ {
			v := 0.0
			for x := 0; x < fpSide; x++ {
				v += half[i][x] * dct[j][x]
			}
			c = append(c, v)
			energy += v * v
		}
	}
	s := slices.Clone(c)
	slices.Sort(s)
	mid := (s[127] + s[128]) / 2
	var out [32]byte
	for i, v := range c {
		if v > mid {
			out[i/8] |= 1 << (i % 8)
		}
	}
	return hex.EncodeToString(out[:]), math.Sqrt(energy)/fpSide > 3
}

// fingerprints returns the image's fingerprint first, then those of its
// rotations and mirror images, so flipping a blocked image doesn't help.
// Nearly blank images would all look alike, so they only match exactly.
func fingerprints(img *image.RGBA) []string {
	small := image.NewRGBA(image.Rect(0, 0, fpSide, fpSide))
	draw.BiLinear.Scale(small, small.Bounds(), img, img.Bounds(), draw.Src, nil)
	var g grid
	for y := range g {
		for x := range g[y] {
			p := small.Pix[small.PixOffset(x, y):]
			g[y][x] = 0.299*float64(p[0]) + 0.587*float64(p[1]) + 0.114*float64(p[2])
		}
	}
	first, detailed := g.hash()
	if !detailed {
		s := sha256.Sum256(img.Pix)
		return []string{"exact:" + hex.EncodeToString(s[:])}
	}
	out := []string{first}
	for k := 1; k < 8; k++ {
		var t grid
		for y := range t {
			for x := range t[y] {
				a, b := y, x
				if k&1 != 0 {
					a = fpSide - 1 - a
				}
				if k&2 != 0 {
					b = fpSide - 1 - b
				}
				if k&4 != 0 {
					a, b = b, a
				}
				t[y][x] = g[a][b]
			}
		}
		h, _ := t.hash()
		out = append(out, h)
	}
	return out
}

func sameImage(a, b string) bool {
	if a == b {
		return true
	}
	x, e1 := hex.DecodeString(a)
	y, e2 := hex.DecodeString(b)
	if e1 != nil || e2 != nil || len(x) != 32 || len(y) != 32 {
		return false
	}
	n := 0
	for i := range x {
		n += bits.OnesCount8(x[i] ^ y[i])
	}
	return n <= fpMatch
}
