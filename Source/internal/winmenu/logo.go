package winmenu

import (
	"image"
	"math"
)

// logo is a picture shown in a row's icon box, scaled once per size and kept.
type logo struct {
	w, h   int
	src    []float64 // premultiplied RGBA, 0 to 1
	scaled map[int][]byte
}

func newLogo(img image.Image) *logo {
	b := trimmed(img)
	lg := &logo{w: b.Dx(), h: b.Dy(), src: make([]float64, b.Dx()*b.Dy()*4), scaled: map[int][]byte{}}
	for y := 0; y < lg.h; y++ {
		for x := 0; x < lg.w; x++ {
			r, g, bl, a := img.At(b.Min.X+x, b.Min.Y+y).RGBA() // already premultiplied, 16-bit
			i := (y*lg.w + x) * 4
			lg.src[i], lg.src[i+1], lg.src[i+2], lg.src[i+3] = float64(r)/0xFFFF, float64(g)/0xFFFF, float64(bl)/0xFFFF, float64(a)/0xFFFF
		}
	}
	return lg
}

// trimmed is the part of img inside its clear border. The providers' logos come with about a tenth of
// their width empty on each side, which made them look smaller than the row icons beside them, so
// the drawing itself is what fills the icon box.
func trimmed(img image.Image) image.Rectangle {
	b := img.Bounds()
	const clear = 0x0808 // nearly transparent counts as empty: edge antialiasing
	minX, minY, maxX, maxY := b.Max.X, b.Max.Y, b.Min.X-1, b.Min.Y-1
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if _, _, _, a := img.At(x, y).RGBA(); a > clear {
				minX, maxX = min(minX, x), max(maxX, x)
				minY, maxY = min(minY, y), max(maxY, y)
			}
		}
	}
	if maxX < minX {
		return b // nothing visible: keep it as it is
	}
	return image.Rect(minX, minY, maxX+1, maxY+1)
}

// at is the logo fitted into a size×size square, centred, as premultiplied BGRA. Each pixel averages
// the part of the source it covers, so a large logo shrinks smoothly instead of shimmering.
func (lg *logo) at(size int) []byte {
	if p, ok := lg.scaled[size]; ok {
		return p
	}
	out := make([]byte, size*size*4)
	lg.scaled[size] = out
	if lg.w == 0 || lg.h == 0 || size <= 0 {
		return out
	}
	s := math.Min(float64(size)/float64(lg.w), float64(size)/float64(lg.h))
	dw, dh := float64(lg.w)*s, float64(lg.h)*s
	ox, oy := (float64(size)-dw)/2, (float64(size)-dh)/2
	for y := 0; y < size; y++ {
		sy0, sy1 := (float64(y)-oy)/s, (float64(y)+1-oy)/s
		for x := 0; x < size; x++ {
			sx0, sx1 := (float64(x)-ox)/s, (float64(x)+1-ox)/s
			var acc [4]float64
			area := (sx1 - sx0) * (sy1 - sy0)
			for py := int(math.Floor(sy0)); float64(py) < sy1; py++ {
				wy := math.Min(sy1, float64(py+1)) - math.Max(sy0, float64(py))
				if py < 0 || py >= lg.h || wy <= 0 {
					continue
				}
				for px := int(math.Floor(sx0)); float64(px) < sx1; px++ {
					wx := math.Min(sx1, float64(px+1)) - math.Max(sx0, float64(px))
					if px < 0 || px >= lg.w || wx <= 0 {
						continue
					}
					i := (py*lg.w + px) * 4
					for c := range acc {
						acc[c] += lg.src[i+c] * wx * wy
					}
				}
			}
			o := (y*size + x) * 4
			out[o] = uint8(math.Round(acc[2] / area * 255)) // B
			out[o+1] = uint8(math.Round(acc[1] / area * 255))
			out[o+2] = uint8(math.Round(acc[0] / area * 255))
			out[o+3] = uint8(math.Round(acc[3] / area * 255))
		}
	}
	return out
}

// drawLogo paints a scaled logo with its top-left at (x0, y0), over what is already there.
// fadedOpacity is how much of a faded row (a turned-off adapter) shows: its text, icon and logo.
const fadedOpacity = 0.4

// drawLogoAt is drawLogo at an opacity from 0 to 1.
func (cv canvas) drawLogoAt(pix []byte, size, x0, y0 int, op float64) {
	if op >= 1 {
		cv.drawLogo(pix, size, x0, y0)
		return
	}
	faded := make([]byte, len(pix)) // premultiplied, so every channel scales alike
	for i, v := range pix {
		faded[i] = uint8(math.Round(float64(v) * op))
	}
	cv.drawLogo(faded, size, x0, y0)
}

func (cv canvas) drawLogo(pix []byte, size, x0, y0 int) {
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			dx, dy := x0+x, y0+y
			if dx < 0 || dy < 0 || dx >= cv.w || dy >= cv.h {
				continue
			}
			s := pix[(y*size+x)*4:]
			if s[3] == 0 {
				continue
			}
			d := cv.pix[(dy*cv.w+dx)*4:]
			keep := 1 - float64(s[3])/255
			for c := 0; c < 4; c++ {
				d[c] = uint8(math.Min(255, math.Round(float64(s[c])+float64(d[c])*keep)))
			}
		}
	}
}
