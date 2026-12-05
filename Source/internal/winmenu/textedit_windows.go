package winmenu

import (
	"unicode"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

// Text editing for the window's own text boxes, and selection in its wrapped notes: what a Windows text
// box does. A click puts the caret where it lands, a drag or Shift+click selects, a double-click selects a
// word and a triple-click everything; Left/Right/Home/End (with Ctrl: by word, with Shift: selecting),
// Delete, Backspace, Ctrl+Backspace, Ctrl+A/C/X/V.

var (
	pGetKeyState        = user32.NewProc("GetKeyState")
	pSetCapture         = user32.NewProc("SetCapture")
	pReleaseCapture     = user32.NewProc("ReleaseCapture")
	pGetDoubleClickTime = user32.NewProc("GetDoubleClickTime")
	pGetSystemMetrics   = user32.NewProc("GetSystemMetrics")
)

const (
	vkDelete      = 0x2E
	vkControl     = 0x11
	wmRButtonDown = 0x0204
	wmContextMenu = 0x007B
)

func keyDown(vk uintptr) bool {
	s, _, _ := pGetKeyState.Call(vk)
	return s&0x8000 != 0
}

// textField is one text box's text, caret and selection (rune indexes; anchor == caret: nothing selected),
// and how far its text is scrolled to keep the caret in view (pixels).
type textField struct {
	buf           []rune
	caret, anchor int
	scroll        int
}

func (e *textField) set(s string) {
	e.buf = []rune(s)
	e.caret, e.anchor, e.scroll = len(e.buf), len(e.buf), 0
}

func (e *textField) text() string { return string(e.buf) }

func (e *textField) sel() (int, int) {
	if e.anchor < e.caret {
		return e.anchor, e.caret
	}
	return e.caret, e.anchor
}

func (e *textField) hasSel() bool { return e.anchor != e.caret }

func (e *textField) selected() string {
	a, b := e.sel()
	return string(e.buf[a:b])
}

func (e *textField) moveTo(i int, extend bool) {
	i = max(0, min(i, len(e.buf)))
	e.caret = i
	if !extend {
		e.anchor = i
	}
}

func (e *textField) selectAll() { e.anchor, e.caret = 0, len(e.buf) }

// deleteSel removes the selection; false when there was none.
func (e *textField) deleteSel() bool {
	if !e.hasSel() {
		return false
	}
	a, b := e.sel()
	e.buf = append(e.buf[:a:a], e.buf[b:]...)
	e.caret, e.anchor = a, a
	return true
}

// insert puts r at the caret, in place of the selection.
func (e *textField) insert(r []rune) {
	e.deleteSel()
	nb := make([]rune, 0, len(e.buf)+len(r))
	nb = append(nb, e.buf[:e.caret]...)
	nb = append(nb, r...)
	nb = append(nb, e.buf[e.caret:]...)
	e.buf = nb
	e.caret += len(r)
	e.anchor = e.caret
}

func (e *textField) deleteRange(a, b int) {
	a, b = max(0, a), min(len(e.buf), b)
	if a >= b {
		return
	}
	e.buf = append(e.buf[:a:a], e.buf[b:]...)
	e.caret, e.anchor = a, a
}

// wordChar is what a double-click or Ctrl+arrow treats as part of a word.
func wordChar(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }

// wordLeft is where Ctrl+Left goes from i: the start of this word or the one before.
func wordLeft(buf []rune, i int) int {
	for i > 0 && !wordChar(buf[i-1]) {
		i--
	}
	for i > 0 && wordChar(buf[i-1]) {
		i--
	}
	return i
}

// wordRight is where Ctrl+Right goes from i: the start of the next word.
func wordRight(buf []rune, i int) int {
	for i < len(buf) && wordChar(buf[i]) {
		i++
	}
	for i < len(buf) && !wordChar(buf[i]) {
		i++
	}
	return i
}

// wordAt is the word around i (or the run of non-word characters there), for a double-click.
func wordAt(buf []rune, i int) (int, int) {
	if len(buf) == 0 {
		return 0, 0
	}
	if i >= len(buf) {
		i = len(buf) - 1
	}
	in := wordChar(buf[i])
	a, b := i, i
	for a > 0 && wordChar(buf[a-1]) == in && buf[a-1] != '\n' {
		a--
	}
	for b < len(buf) && wordChar(buf[b]) == in && buf[b] != '\n' {
		b++
	}
	return a, b
}

// lineAt is the line around i without its leading spaces, for a triple-click in the notes: a command
// shown indented comes out without the indent.
func lineAt(buf []rune, i int) (int, int) {
	i = max(0, min(i, len(buf)))
	a, b := i, i
	for a > 0 && buf[a-1] != '\n' {
		a--
	}
	for b < len(buf) && buf[b] != '\n' {
		b++
	}
	for a < b && buf[a] == ' ' {
		a++
	}
	return a, b
}

// clicks counts a click with the ones before it at the same spot: 1, 2 (double) or 3 (triple).
type clicks struct {
	at      uint32
	x, y, n int
	id      string
}

var pGetMessageTime = user32.NewProc("GetMessageTime")

func (c *clicks) add(id string, x, y int) int {
	t, _, _ := pGetMessageTime.Call()
	dt, _, _ := pGetDoubleClickTime.Call()
	cx, _, _ := pGetSystemMetrics.Call(36) // SM_CXDOUBLECLK
	cy, _, _ := pGetSystemMetrics.Call(37)
	now := uint32(t)
	if c.n > 0 && id == c.id && now-c.at <= uint32(dt) && abs(x-c.x) <= int(cx)/2 && abs(y-c.y) <= int(cy)/2 {
		c.n = c.n%3 + 1
	} else {
		c.n = 1
	}
	c.at, c.x, c.y, c.id = now, x, y, id
	return c.n
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// The notes (wrapped text) hit-tested and highlighted with DirectWrite's own layout, so a selection follows
// the lines exactly as they are drawn. Positions are UTF-16 indexes, as DirectWrite's.

const (
	layoutHitTestPoint = 64
	layoutHitTestRange = 66
)

type hitMetrics struct {
	pos, length              uint32
	left, top, width, height float32
	bidi                     uint32
	isText, isTrimmed        int32
}

// wrapHit is the UTF-16 position in s, laid out in f at w×h, nearest to the point (x, y) in the layout.
func wrapHit(s string, f *comObject, w, h float64, x, y int) int {
	l := newLayout(s, f, w, h)
	if l == nil {
		return 0
	}
	defer l.release()
	var trailing, inside int32
	var m hitMetrics
	l.call(layoutHitTestPoint, float32Arg(float64(x)), float32Arg(float64(y)), uintptr(unsafe.Pointer(&trailing)), uintptr(unsafe.Pointer(&inside)), uintptr(unsafe.Pointer(&m)))
	p := int(m.pos)
	if trailing != 0 {
		p += int(m.length)
	}
	return p
}

// wrapRects are the boxes that cover positions a..b of s, laid out in f at w×h (relative to the layout).
func wrapRects(s string, f *comObject, w, h float64, a, b int) []rect {
	if a >= b {
		return nil
	}
	l := newLayout(s, f, w, h)
	if l == nil {
		return nil
	}
	defer l.release()
	ms := make([]hitMetrics, 64)
	var n uint32
	l.call(layoutHitTestRange, uintptr(a), uintptr(b-a), float32Arg(0), float32Arg(0), uintptr(unsafe.Pointer(&ms[0])), uintptr(len(ms)), uintptr(unsafe.Pointer(&n)))
	out := make([]rect, 0, n)
	for _, m := range ms[:min(int(n), len(ms))] {
		r := rect{int(m.left), int(m.top), int(m.left + m.width + 0.5), int(m.top + m.height + 0.5)}
		if r.right <= r.left { // an empty line break: show a sliver, as Windows does
			r.right = r.left + 4
		}
		out = append(out, r)
	}
	return out
}

// wrapHeight is how tall s is when laid out in f at width w.
func wrapHeight(s string, f *comObject, w float64) int {
	l := newLayout(s, f, w, 1e6)
	if l == nil {
		return 0
	}
	defer l.release()
	var m struct {
		left, top, width, withTrailing, height, layoutW, layoutH float32
		depth, lines                                             uint32
	}
	l.call(layoutGetMetrics, uintptr(unsafe.Pointer(&m)))
	return int(m.height + 0.99)
}

// runeIndex turns a UTF-16 position in s into a rune index; utf16Index turns it back.
func runeIndex(s string, pos16 int) int {
	n, i := 0, 0
	for _, r := range s {
		if n >= pos16 {
			return i
		}
		n += len(utf16.Encode([]rune{r}))
		i++
	}
	return i
}

func utf16Index(s string, runeIdx int) int {
	n, i := 0, 0
	for _, r := range s {
		if i >= runeIdx {
			return n
		}
		n += len(utf16.Encode([]rune{r}))
		i++
	}
	return n
}

// selectionColor is a selection's background: the system accent itself (not the lighter or darker shade
// the controls use), with white text over it, as in Windows 11's text boxes.
func selectionColor() color {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\DWM`, registry.QUERY_VALUE)
	if err != nil {
		return color{0, 120, 212, 1}
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("AccentColor") // 0xAABBGGRR
	if err != nil {
		return color{0, 120, 212, 1}
	}
	return color{uint8(v), uint8(v >> 8), uint8(v >> 16), 1}
}
