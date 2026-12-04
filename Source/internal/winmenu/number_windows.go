package winmenu

import (
	"image"
	"math"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// NumberImage draws a short number, such as a speed ("79", "7.0", "126"), as large as it fits in a
// size x size square, in Windows 11's own font (Segoe UI Variable, semibold) through DirectWrite, the way
// the menu draws its text. The ink is r, g, b; the picture's alpha is the text's antialiased coverage.
// It returns nil if DirectWrite can't be used, so the caller can fall back on something else.
//
// It may be called from any goroutine: it has its own factories and target, separate from the menu
// thread's, and a lock around them.
func NumberImage(s string, size int, r, g, b uint8) *image.NRGBA {
	if s == "" || size < 8 {
		return nil
	}
	num.mu.Lock()
	defer num.mu.Unlock()
	if !num.init() {
		return nil
	}
	key := numberKey{s, size, r, g, b}
	if img, ok := num.done[key]; ok { // speeds repeat: the same picture is not drawn twice
		return img
	}
	main, suffix := splitSuffix(s)
	// Segoe UI's digits all have the same width (tabular, see draw), so the layout depends only on the
	// number's shape: "126" and "999" are both "000". Fitting takes several drawings; it is done once per
	// shape and size.
	shape := []byte(main)
	for i, c := range shape {
		if c >= '0' && c <= '9' {
			shape[i] = '0'
		}
	}
	fk := fitKey{string(shape) + suffix, size}
	lay, ok := num.layouts[fk]
	if !ok {
		var good bool
		if lay, good = num.layout(string(shape), suffix, size); !good {
			return nil
		}
		num.layouts[fk] = lay
	}
	img := num.render(main, suffix, size, fk, lay, r, g, b)
	if img != nil {
		if len(num.done) >= 512 { // a few days of different speeds: start again rather than grow
			clear(num.done)
		}
		num.done[key] = img
	}
	return img
}

// splitSuffix parts "1.3G" into the number and its unit letter, which is drawn small and raised.
func splitSuffix(s string) (main, suffix string) {
	if n := len(s); n > 1 && (s[n-1] < '0' || s[n-1] > '9') && s[n-1] != '.' && s[n-1] != '-' {
		return s[:n-1], s[n-1:]
	}
	return s, ""
}

type numberKey struct {
	s       string
	size    int
	r, g, b uint8
}

type fitKey struct {
	shape string // the number's shape and its suffix, as "0.0G"
	size  int
}

// numberFit is a font size, where the ink then is relative to the layout's origin, and where that origin
// goes in the square: whole pixels, so the strokes land where DirectWrite put them.
type numberFit struct {
	px     float64
	box    inkBox
	ox, oy float64
}

// numberLayout is the number and, if it has one, its small raised suffix.
type numberLayout struct {
	main, suffix numberFit
}

// suffixHeight is how tall the raised suffix's ink is, against the number's.
const suffixHeight = 0.6

// layout fits a number's shape in the square: alone it is centred and as large as fits; with a suffix the
// number is made as large as fits beside a small suffix whose top lines up with the number's.
func (n *numberText) layout(shape, suffix string, size int) (numberLayout, bool) {
	sz := float64(size)
	if suffix == "" {
		m, ok := n.fitIn(shape, sz, sz, size)
		if !ok {
			return numberLayout{}, false
		}
		m.ox = math.Round((sz-m.box.w())/2 - m.box.left)
		m.oy = math.Round((sz-m.box.h())/2 - m.box.top)
		return numberLayout{main: m}, true
	}
	gap := math.Max(1, math.Round(sz/16))
	unit, ok := n.measure(suffix, sz, size) // its proportions, at the square's size
	if !ok {
		return numberLayout{}, false
	}
	var m, sf numberFit
	sw := unit.w() * suffixHeight // a first guess of its width
	for i := 0; i < 4; i++ {
		if m, ok = n.fitIn(shape, sz-gap-sw, sz, size); !ok {
			return numberLayout{}, false
		}
		sf.px = sz * suffixHeight * m.box.h() / unit.h()
		if sf.box, ok = n.measure(suffix, sf.px, size); !ok {
			return numberLayout{}, false
		}
		if math.Abs(sf.box.w()-sw) < 0.5 {
			break
		}
		sw = sf.box.w()
	}
	left := math.Round((sz - (m.box.w() + gap + sf.box.w())) / 2)
	m.ox = left - m.box.left
	m.oy = math.Round((sz-m.box.h())/2 - m.box.top)
	sf.ox = math.Round(left + m.box.w() + gap - sf.box.left)
	sf.oy = math.Round(m.oy + m.box.top - sf.box.top) // tops level
	return numberLayout{main: m, suffix: sf}, true
}

// fitIn finds the font size at which s's ink is as large as fits in maxW x maxH.
func (n *numberText) fitIn(s string, maxW, maxH float64, size int) (numberFit, bool) {
	// Measure the ink at a first guess, scale the font to the box, and repeat until it settles: the
	// strokes change a little with the size, so one step is not exact.
	px := float64(size)
	var box inkBox
	for i := 0; i < 5; i++ {
		var ok bool
		if box, ok = n.measure(s, px, size); !ok {
			return numberFit{}, false
		}
		f := math.Min(maxW/box.w(), maxH/box.h())
		px *= f
		if math.Abs(f-1) < 0.01 {
			break
		}
	}
	for i := 0; i < 40; i++ { // then make sure it fits: never cut off a digit
		var ok bool
		if box, ok = n.measure(s, px, size); !ok {
			return numberFit{}, false
		}
		if box.w() <= maxW && box.h() <= maxH {
			break
		}
		px -= 0.25
	}
	return numberFit{px: px, box: box}, true
}

// render puts the number together from its characters, each drawn once by DirectWrite in its own place
// in the number and kept: after the first few updates a new speed costs only adding up a few hundred
// bytes. A character is drawn alone by drawing the number's shape with the others clear (see draw), so it
// lands on the same fractional position, with the same antialiasing, as in the whole number. Where two
// characters' soft edges meet they are combined the way Direct2D draws one over the other.
func (n *numberText) render(main, suffix string, size int, fk fitKey, lay numberLayout, r, g, b uint8) *image.NRGBA {
	shape := fk.shape[:len(fk.shape)-len(suffix)]
	if len(main) != len(shape) {
		return nil
	}
	cov := make([]byte, size*size)
	add := func(gk glyphKey, draw func() []byte) bool {
		gl, ok := n.glyphs[gk]
		if !ok {
			if gl = draw(); gl == nil {
				return false
			}
			n.glyphs[gk] = gl
		}
		over(cov, gl)
		return true
	}
	for k := 0; k < len(main); k++ {
		text := []byte(shape)
		text[k] = main[k]
		if !add(glyphKey{fk, k, main[k]}, func() []byte { return n.drawFitted(string(text), size, lay.main, k) }) {
			return nil
		}
	}
	if suffix != "" && !add(glyphKey{fk, -1, suffix[0]}, func() []byte { return n.drawFitted(suffix, size, lay.suffix, -1) }) {
		return nil
	}
	return coverageImage(cov, size, r, g, b)
}

// over draws coverage b over a, as Direct2D draws one character over another.
func over(a, b []byte) {
	for i, v := range b {
		if v != 0 {
			c := int(a[i])
			a[i] = byte(c + int(v) - (c*int(v)+127)/255)
		}
	}
}

// renderWhole draws the number in one go, as DirectWrite would, and its suffix: what render must match
// (see the test).
func (n *numberText) renderWhole(main, suffix string, size int, lay numberLayout, r, g, b uint8) *image.NRGBA {
	cov := n.drawFitted(main, size, lay.main, -1)
	if cov == nil {
		return nil
	}
	if suffix != "" {
		sc := n.drawFitted(suffix, size, lay.suffix, -1)
		if sc == nil {
			return nil
		}
		over(cov, sc)
	}
	return coverageImage(cov, size, r, g, b)
}

// drawFitted draws text at fit's size and place and returns the square's coverage. It is drawn with the
// same room around it as when it was measured, then cut out: a layout as narrow as the icon would not
// draw the same.
func (n *numberText) drawFitted(text string, size int, fit numberFit, only int) []byte {
	pad := size * 2
	w, h := size*6+pad*2, size*3+pad*2
	all := n.draw(text, fit.px, w, h, float64(pad)+fit.ox, float64(pad)+fit.oy, only)
	if all == nil {
		return nil
	}
	cov := make([]byte, size*size)
	for py := 0; py < size; py++ {
		copy(cov[py*size:(py+1)*size], all[(pad+py)*w+pad:])
	}
	return cov
}
func coverageImage(cov []byte, size int, r, g, b uint8) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	for i, a := range cov {
		if a != 0 {
			o := i * 4
			img.Pix[o], img.Pix[o+1], img.Pix[o+2], img.Pix[o+3] = r, g, b, a
		}
	}
	return img
}

type glyphKey struct {
	fit  fitKey
	slot int
	ch   byte
}

// inkBox is where the drawn text has ink, in pixels from the layout's origin.
type inkBox struct{ left, top, right, bottom float64 }

func (b inkBox) w() float64 { return b.right - b.left }
func (b inkBox) h() float64 { return b.bottom - b.top }

type numberText struct {
	mu            sync.Mutex
	tried         bool
	d2d, dw       *comObject
	target, brush *comObject
	clear, tnum   *comObject // a see-through brush, and the tabular-digits feature
	family        string
	layouts       map[fitKey]numberLayout
	done          map[numberKey]*image.NRGBA
	glyphs        map[glyphKey][]byte
}

var num numberText

func (n *numberText) init() bool {
	if n.tried {
		return n.brush != nil
	}
	n.tried = true
	n.layouts, n.done, n.glyphs = map[fitKey]numberLayout{}, map[numberKey]*image.NRGBA{}, map[glyphKey][]byte{}
	pD2D1CreateFactory.Call(0, uintptr(unsafe.Pointer(&iidD2DFactory)), 0, uintptr(unsafe.Pointer(&n.d2d)))
	pDWriteCreateFactory.Call(0, uintptr(unsafe.Pointer(&iidDWFactory)), uintptr(unsafe.Pointer(&n.dw)))
	if n.d2d == nil || n.dw == nil {
		return false
	}
	const software, bgra8, premultiplied, grayscale = 1, 87, 1, 2
	props := struct {
		kind, format, alpha uint32
		dpiX, dpiY          float32
		usage, minLevel     uint32
	}{kind: software, format: bgra8, alpha: premultiplied, dpiX: baseDPI, dpiY: baseDPI}
	if failed(n.d2d.call(d2dFactoryCreateDCTarget, uintptr(unsafe.Pointer(&props)), uintptr(unsafe.Pointer(&n.target)))) || n.target == nil {
		n.target = nil
		return false
	}
	n.target.call(rtSetTextAntialias, grayscale)
	var params *comObject
	const flatPixels, naturalSymmetric = 0, 5
	n.dw.call(dwCustomParams, float32Arg(textGamma), float32Arg(0), float32Arg(0), flatPixels, naturalSymmetric, uintptr(unsafe.Pointer(&params)))
	if params != nil {
		n.target.call(rtSetTextParams, uintptr(unsafe.Pointer(params)))
		params.release()
	}
	white := [4]float32{1, 1, 1, 1}
	n.target.call(rtCreateSolidBrush, uintptr(unsafe.Pointer(&white)), 0, uintptr(unsafe.Pointer(&n.brush)))
	clearInk := [4]float32{0, 0, 0, 0}
	n.target.call(rtCreateSolidBrush, uintptr(unsafe.Pointer(&clearInk)), 0, uintptr(unsafe.Pointer(&n.clear)))
	if n.dw.call(dwCreateTypography, uintptr(unsafe.Pointer(&n.tnum))) == 0 && n.tnum != nil {
		const tnum = 't' | 'n'<<8 | 'u'<<16 | 'm'<<24
		n.tnum.call(typographyAddFeature, tnum|1<<32) // DWRITE_FONT_FEATURE{tnum, 1}, by value
	}
	n.family = firstInstalledIn(n.dw, "Segoe UI Variable Display", "Segoe UI")
	return n.brush != nil && n.clear != nil
}

// vtable indexes used only here (dwrite.h).
const (
	dwCreateTypography     = 16
	typographyAddFeature   = 3
	layoutSetDrawingEffect = 38
	layoutSetTypography    = 40
)

// measure draws s at px with room around it and reports where its ink is.
func (n *numberText) measure(s string, px float64, size int) (inkBox, bool) {
	pad := size * 2
	w, h := size*6+pad*2, size*3+pad*2
	cov := n.draw(s, px, w, h, float64(pad), float64(pad), -1)
	if cov == nil {
		return inkBox{}, false
	}
	x0, y0, x1, y1 := w, h, -1, -1
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			if cov[y*w+x] > 8 { // the faintest fringe doesn't count as the digit's edge
				x0, y0 = min(x0, x), min(y0, y)
				x1, y1 = max(x1, x), max(y1, y)
			}
		}
	}
	if x1 < 0 {
		return inkBox{}, false
	}
	p := float64(pad)
	return inkBox{float64(x0) - p, float64(y0) - p, float64(x1+1) - p, float64(y1+1) - p}, true
}

// draw renders s in white at px, its layout's origin at x, y, into a w x h frame, and returns each
// pixel's coverage (the alpha, 0 to 255). only >= 0 draws only that character, the others laid out as usual
// but painted with a clear brush, so it lands exactly where it does in the whole text. Digits are tabular
// (the font's tnum feature): all as wide as each other, so a number keeps its width and its places.
func (n *numberText) draw(s string, px float64, w, h int, x, y float64, only int) []byte {
	const semibold, normalStyle, normalStretch = 600, 0, 5
	var f *comObject
	wfamily, _ := windows.UTF16PtrFromString(n.family)
	wlocale, _ := windows.UTF16PtrFromString("en-us")
	n.dw.call(dwCreateTextFormat, uintptr(unsafe.Pointer(wfamily)), 0, semibold, normalStyle, normalStretch, float32Arg(px), uintptr(unsafe.Pointer(wlocale)), uintptr(unsafe.Pointer(&f)))
	if f == nil {
		return nil
	}
	defer f.release()
	const noWrap = 1
	f.call(fmtSetWrapping, noWrap)
	u, _ := windows.UTF16FromString(s)
	var l *comObject
	n.dw.call(dwCreateTextLayout, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(f)), float32Arg(float64(w)), float32Arg(float64(h)), uintptr(unsafe.Pointer(&l)))
	if l == nil {
		return nil
	}
	defer l.release()
	whole := uintptr(len(u)-1) << 32 // DWRITE_TEXT_RANGE{0, all}, passed by value
	if n.tnum != nil {
		l.call(layoutSetTypography, uintptr(unsafe.Pointer(n.tnum)), whole)
	}
	if only >= 0 {
		l.call(layoutSetDrawingEffect, uintptr(unsafe.Pointer(n.clear)), whole)
		l.call(layoutSetDrawingEffect, 0, uintptr(only)|1<<32)
	}

	frame := newDIB(w, h)
	if frame == nil {
		return nil
	}
	defer frame.free()
	clear(frame.pix)
	rc := rect32{0, 0, int32(w), int32(h)}
	if failed(n.target.call(dcBindDC, frame.dc, uintptr(unsafe.Pointer(&rc)))) {
		return nil
	}
	n.target.call(rtBeginDraw)
	origin := uintptr(math.Float32bits(float32(x))) | uintptr(math.Float32bits(float32(y)))<<32
	n.target.call(rtDrawTextLayout, origin, uintptr(unsafe.Pointer(l)), uintptr(unsafe.Pointer(n.brush)), 0)
	if failed(n.target.call(rtEndDraw, 0, 0)) {
		return nil
	}
	cov := make([]byte, w*h)
	for i := range cov {
		cov[i] = frame.pix[i*4+3]
	}
	return cov
}

// firstInstalledIn is firstInstalled with a factory of its own.
func firstInstalledIn(dw *comObject, names ...string) string {
	var fonts *comObject
	dw.call(dwGetSystemFonts, uintptr(unsafe.Pointer(&fonts)), 0)
	if fonts == nil {
		return names[len(names)-1]
	}
	defer fonts.release()
	for _, name := range names {
		var index, exists uint32
		wname, _ := windows.UTF16PtrFromString(name)
		fonts.call(collFindFamily, uintptr(unsafe.Pointer(wname)), uintptr(unsafe.Pointer(&index)), uintptr(unsafe.Pointer(&exists)))
		if exists != 0 {
			return name
		}
	}
	return names[len(names)-1]
}
