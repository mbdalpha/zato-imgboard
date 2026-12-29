package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/gif"
	"image/jpeg"
	_ "image/png"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	ort "github.com/yalue/onnxruntime_go"
	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

const (
	maxUpload  = 4 << 20
	maxPixels  = 20_000_000
	maxSide    = 8000
	outSide    = 1600
	thumbSide  = 250
	modelSide  = 224
	modelSHA   = "fef443ed68ae25ed693b6fef9e456071692ed3963cff4168acb39c3de6f017e7"
	jpegQ      = 88
	thumbJpegQ = 80
)

// scanResult is what the scanner sends back. Image and Thumb are fresh JPEGs
// encoded from pixels, so nothing from the uploaded file's bytes survives.
type scanResult struct {
	Error        string  `json:"error,omitempty"`
	Gore         float32 `json:"gore"`
	Porn         float32 `json:"porn"`
	Image, Thumb []byte
	W, H         int
	Prints       []string // fingerprints: as is, then rotated and mirrored
}

type classifier struct {
	mu   sync.Mutex
	in   *ort.Tensor[float32]
	out  *ort.Tensor[float32]
	sess *ort.AdvancedSession
}

func newClassifier(modelPath string) (*classifier, error) {
	model, err := os.ReadFile(modelPath)
	if err != nil {
		return nil, err
	}
	if s := sha256.Sum256(model); hex.EncodeToString(s[:]) != modelSHA {
		return nil, errors.New("model file does not match its pinned hash; run fetch.sh")
	}
	ort.SetSharedLibraryPath(os.Getenv("ORT_LIB"))
	if err := ort.InitializeEnvironment(); err != nil {
		return nil, err
	}
	ins, outs, err := ort.GetInputOutputInfoWithONNXData(model)
	if err != nil {
		return nil, err
	}
	if len(ins) != 1 || len(outs) != 1 {
		return nil, errors.New("unexpected model shape")
	}
	c := &classifier{}
	if c.in, err = ort.NewEmptyTensor[float32](ort.NewShape(1, 3, modelSide, modelSide)); err != nil {
		return nil, err
	}
	if c.out, err = ort.NewEmptyTensor[float32](ort.NewShape(1, 3)); err != nil {
		return nil, err
	}
	opt, err := ort.NewSessionOptions()
	if err != nil {
		return nil, err
	}
	defer opt.Destroy()
	if err := opt.SetIntraOpNumThreads(2); err != nil {
		return nil, err
	}
	c.sess, err = ort.NewAdvancedSessionWithONNXData(model, []string{ins[0].Name}, []string{outs[0].Name},
		[]ort.Value{c.in}, []ort.Value{c.out}, opt)
	return c, err
}

// score runs the model on one region and returns (gore, porn).
func (c *classifier) score(img image.Image, r image.Rectangle) (float32, float32, error) {
	small := image.NewRGBA(image.Rect(0, 0, modelSide, modelSide))
	draw.BiLinear.Scale(small, small.Bounds(), img, r, draw.Src, nil)
	d := c.in.GetData()
	const n = modelSide * modelSide
	for i := 0; i < n; i++ {
		d[i], d[n+i], d[2*n+i] = float32(small.Pix[4*i]), float32(small.Pix[4*i+1]), float32(small.Pix[4*i+2])
	}
	if err := c.sess.Run(); err != nil {
		return 0, 0, err
	}
	p := c.out.GetData() // NSFL, NSFW, SFW; softmax is part of the graph
	if s := p[0] + p[1] + p[2]; !(s > 0.98 && s < 1.02) {
		return 0, 0, fmt.Errorf("model returned %v, not probabilities", p)
	}
	return p[0], p[1], nil
}

// regions is the whole picture plus square crops along the long side, so
// something small in a tall or wide image still gets looked at.
func regions(b image.Rectangle) []image.Rectangle {
	out := []image.Rectangle{b}
	w, h := b.Dx(), b.Dy()
	s := min(w, h)
	if long := max(w, h); long*10 > s*12 {
		n := min(long/s+1, 6)
		for i := 0; i < n; i++ {
			o := (long - s) * i / (n - 1)
			if w > h {
				out = append(out, image.Rect(b.Min.X+o, b.Min.Y, b.Min.X+o+s, b.Min.Y+s))
			} else {
				out = append(out, image.Rect(b.Min.X, b.Min.Y+o, b.Min.X+s, b.Min.Y+o+s))
			}
		}
	}
	return out
}

func fit(w, h, side int) (int, int) {
	if w <= side && h <= side {
		return w, h
	}
	if w > h {
		return side, max(1, h*side/w)
	}
	return max(1, w*side/h), side
}

func flatten(src image.Image, side int) *image.RGBA {
	b := src.Bounds()
	w, h := fit(b.Dx(), b.Dy(), side)
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	draw.Draw(dst, dst.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.ApproxBiLinear.Scale(dst, dst.Bounds(), src, b, draw.Over, nil)
	return dst
}

// orientation reads the EXIF rotation tag, since re-encoding drops it.
func orientation(d []byte) int {
	if len(d) < 4 || d[0] != 0xFF || d[1] != 0xD8 {
		return 1
	}
	for i := 2; i+4 <= len(d) && d[i] == 0xFF; {
		n := int(binary.BigEndian.Uint16(d[i+2:]))
		if d[i+1] == 0xDA || n < 2 || i+2+n > len(d) {
			return 1
		}
		seg := d[i+4 : i+2+n]
		if d[i+1] == 0xE1 && len(seg) >= 14 && string(seg[:6]) == "Exif\x00\x00" {
			t := seg[6:]
			var o binary.ByteOrder = binary.LittleEndian
			if t[0] == 'M' {
				o = binary.BigEndian
			}
			off := int64(o.Uint32(t[4:]))
			if off+2 > int64(len(t)) {
				return 1
			}
			cnt := int64(o.Uint16(t[off:]))
			for k := int64(0); k < cnt; k++ {
				e := off + 2 + 12*k
				if e+12 > int64(len(t)) {
					return 1
				}
				if o.Uint16(t[e:]) == 0x0112 {
					if v := int(o.Uint16(t[e+8:])); v >= 1 && v <= 8 {
						return v
					}
					return 1
				}
			}
			return 1
		}
		i += 2 + n
	}
	return 1
}

func orient(src *image.RGBA, o int) *image.RGBA {
	if o <= 1 {
		return src
	}
	w, h := src.Rect.Dx(), src.Rect.Dy()
	dw, dh := w, h
	if o >= 5 {
		dw, dh = h, w
	}
	dst := image.NewRGBA(image.Rect(0, 0, dw, dh))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			var X, Y int
			switch o {
			case 2:
				X, Y = w-1-x, y
			case 3:
				X, Y = w-1-x, h-1-y
			case 4:
				X, Y = x, h-1-y
			case 5:
				X, Y = y, x
			case 6:
				X, Y = h-1-y, x
			case 7:
				X, Y = h-1-y, w-1-x
			case 8:
				X, Y = y, w-1-x
			}
			copy(dst.Pix[dst.PixOffset(X, Y):][:4], src.Pix[src.PixOffset(x, y):][:4])
		}
	}
	return dst
}

func (c *classifier) process(data []byte) (res scanResult, err error) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("decoder panic: %v", p)
			err = errors.New("that image could not be read")
		}
	}()
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return res, errors.New("only JPEG, PNG, GIF and WebP images are accepted")
	}
	if cfg.Width < 1 || cfg.Height < 1 || cfg.Width > maxSide || cfg.Height > maxSide || cfg.Width*cfg.Height > maxPixels {
		return res, errors.New("image dimensions are too large")
	}
	if cfg.Width > 20*cfg.Height || cfg.Height > 20*cfg.Width {
		return res, errors.New("image is too long and thin")
	}
	src, _, err := image.Decode(bytes.NewReader(data)) // first frame only for GIFs
	if err != nil {
		return res, errors.New("that image could not be read")
	}
	img := flatten(src, outSide)
	if format == "jpeg" {
		img = orient(img, orientation(data))
	}
	for _, r := range regions(img.Rect) { // score exactly the pixels that get published
		g, p, err := c.score(img, r)
		if err != nil {
			log.Print("model: ", err)
			return res, errors.New("image check failed")
		}
		res.Gore, res.Porn = max(res.Gore, g), max(res.Porn, p)
	}
	res.Prints = fingerprints(img)
	var full, thumb bytes.Buffer
	if err := jpeg.Encode(&full, img, &jpeg.Options{Quality: jpegQ}); err != nil {
		return res, err
	}
	if err := jpeg.Encode(&thumb, flatten(img, thumbSide), &jpeg.Options{Quality: thumbJpegQ}); err != nil {
		return res, err
	}
	res.Image, res.Thumb, res.W, res.H = full.Bytes(), thumb.Bytes(), img.Rect.Dx(), img.Rect.Dy()
	return res, nil
}

func runScanner() error {
	c, err := newClassifier(env("ZATO_MODEL", "model/model.onnx"))
	if err != nil {
		return err
	}
	sock := socketPath()
	os.Remove(sock)
	l, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	if err := os.Chmod(sock, 0o660); err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /scan", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxUpload))
		if err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		c.mu.Lock() // one image at a time bounds memory use
		defer c.mu.Unlock()
		if r.Context().Err() != nil {
			return
		}
		t := time.Now()
		res, err := c.process(data)
		if err != nil {
			res = scanResult{Error: err.Error()}
		}
		log.Printf("scanned %d bytes in %v gore=%.3f porn=%.3f err=%q", len(data), time.Since(t).Round(time.Millisecond), res.Gore, res.Porn, res.Error)
		json.NewEncoder(w).Encode(res)
	})
	log.Print("scanner ready on ", sock)
	return (&http.Server{Handler: mux, ReadTimeout: 15 * time.Second}).Serve(l)
}
