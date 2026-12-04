// Draws the app's icon: a green padlock with a star (the wildcard) on it.
// go run ./tools/icon writes icon.png (256x256) for go-winres.
package main

import (
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
)

func main() {
	const n, ss = 256, 4
	img := image.NewNRGBA(image.Rect(0, 0, n, n))
	green := color.NRGBA{0x16, 0xA3, 0x4A, 0xFF}
	dark := color.NRGBA{0x3B, 0x3B, 0x3B, 0xFF}
	white := color.NRGBA{0xFF, 0xFF, 0xFF, 0xFF}
	roundRect := func(x, y, x0, y0, x1, y1, r float64) bool {
		cx := math.Max(x0+r, math.Min(x, x1-r))
		cy := math.Max(y0+r, math.Min(y, y1-r))
		return math.Hypot(x-cx, y-cy) <= r && x >= x0 && x <= x1 && y >= y0 && y <= y1
	}
	// A five-pointed star centred at (128, 160).
	star := func(x, y float64) bool {
		cx, cy, ro, ri := 128.0, 162.0, 40.0, 17.0
		ang := math.Atan2(x-cx, -(y - cy))
		if ang < 0 {
			ang += 2 * math.Pi
		}
		seg := 2 * math.Pi / 10
		k := math.Floor(ang / seg)
		a0, a1 := k*seg, (k+1)*seg
		r0, r1 := ro, ri
		if int(k)%2 == 1 {
			r0, r1 = ri, ro
		}
		p0x, p0y := cx+r0*math.Sin(a0), cy-r0*math.Cos(a0)
		p1x, p1y := cx+r1*math.Sin(a1), cy-r1*math.Cos(a1)
		// inside the triangle centre, p0, p1
		d := func(ax, ay, bx, by, px, py float64) float64 { return (bx-ax)*(py-ay) - (by-ay)*(px-ax) }
		s1 := d(cx, cy, p0x, p0y, x, y)
		s2 := d(p0x, p0y, p1x, p1y, x, y)
		s3 := d(p1x, p1y, cx, cy, x, y)
		return (s1 >= 0 && s2 >= 0 && s3 >= 0) || (s1 <= 0 && s2 <= 0 && s3 <= 0)
	}
	for py := 0; py < n; py++ {
		for px := 0; px < n; px++ {
			var r, g, b, a float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					x := float64(px) + (float64(sx)+0.5)/ss
					y := float64(py) + (float64(sy)+0.5)/ss
					var c color.NRGBA
					d := math.Hypot(x-128, y-104)
					switch {
					case roundRect(x, y, 40, 96, 216, 236, 28):
						c = green
						if star(x, y) {
							c = white
						}
					case y < 110 && d >= 50 && d <= 72 && y <= 104 || (y >= 104 && y < 110 && ((x >= 56 && x <= 78) || (x >= 178 && x <= 200))):
						c = dark
					default:
						continue
					}
					r += float64(c.R)
					g += float64(c.G)
					b += float64(c.B)
					a++
				}
			}
			if a > 0 {
				img.SetNRGBA(px, py, color.NRGBA{uint8(r / a), uint8(g / a), uint8(b / a), uint8(255 * a / (ss * ss))})
			}
		}
	}
	f, _ := os.Create("icon.png")
	defer f.Close()
	png.Encode(f, img)
}
