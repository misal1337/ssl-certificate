package winmenu

import (
	"math"
	"strings"
	"sync"
	"time"
	"unicode"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The IP settings window: a small Windows 11 dialog with the menu's acrylic, drawn like the menu
// (DirectWrite text over a premultiplied DIB), with "Automatic / Manual" switches, text boxes and
// Save / Cancel. Like WinUI's controls, every hover, press and focus fades in and out, the switch's
// highlight slides, and the window fades in and out. It runs on the menu thread.

// IPDialog is what the window opens with.
type IPDialog struct {
	Title, Subtitle   string
	IPAuto            bool
	IP, Mask, Gateway string
	DNSAuto           bool
	DNS1, DNS2        string
	DNSAutoNote       string // what Automatic DNS means for this adapter
	FocusDNS          bool   // opened from the DNS menu's Custom row
	// Validate checks what was typed when Save is pressed; a non-empty answer is shown and keeps the
	// window open. Submit takes the values. Both run on the menu thread and must not block: the
	// caller answers Submit with DialogDone once the settings are applied.
	Validate func(IPValues) string
	Submit   func(IPValues)
}

// IPValues is what was chosen and typed in the window.
type IPValues struct {
	IPAuto            bool
	IP, Mask, Gateway string
	DNSAuto           bool
	DNS1, DNS2        string
}

var (
	dlgMu      sync.Mutex
	dlgPending *IPDialog
	dlgDone    *string
)

// ShowIPDialog opens the IP settings window, replacing one already open. Any goroutine can call it.
func ShowIPDialog(d IPDialog) {
	dlgMu.Lock()
	dlgPending = &d
	dlgMu.Unlock()
	pPostMessage.Call(ctlHwnd.Load(), wmAppDialog, 0, 0)
}

// DialogDone answers Submit: "" closes the window, anything else is shown in it as an error.
func DialogDone(errText string) {
	dlgMu.Lock()
	dlgDone = &errText
	dlgMu.Unlock()
	pPostMessage.Call(ctlHwnd.Load(), wmAppDialogDone, 0, 0)
}

const (
	wmAppDialog     = 0x8003
	wmAppDialogDone = 0x8004
	wmClose         = 0x0010
	wmSetCursor     = 0x0020
	wmLButtonDown   = 0x0201
	vkTab, vkShift  = 0x09, 0x10
	htCaption       = 2
	wsSysMenu       = 0x00080000
	wsMinimizeBox   = 0x00020000
	wsExAppWindow   = 0x00040000
	swpNoZOrder     = 0x0004
	dlgMaxRunes     = 45
	// The window's timers share the menu's numbers, so fadeOut stops them too.
	timerDlgAnim  = timerFade
	timerDlgCaret = timerCaret
	pillMs        = 167.0 // the switch's highlight sliding across, as WinUI's selection indicator
)

// Sizes in dips, after WinUI's ContentDialog: 24 around, 32-dip controls, a footer band for the buttons.
const (
	dlgW          = 440.0
	dlgPad        = 24.0
	dlgLabelW     = 112.0
	dlgCtl        = 32.0
	dlgRowStep    = 40.0
	dlgFooterH    = 80.0
	dlgRadius     = 4.0
	dlgTextPad    = 11.0 // a text box's edge to its text
	dipTitleFont  = 20.0
	dlgSegInset   = 3.0
	dlgButtonGap  = 8.0
	dlgNoteH      = 40.0
	dlgTitleH     = 28.0
	dlgSubtitleH  = 20.0
	dlgHeadingH   = 20.0
	dlgSectionGap = 16.0
)

type dlgField struct {
	label, hint string
	buf         []rune
	dns         bool // in the DNS section
	box         rect
}

type dialog struct {
	hwnd      uintptr
	dpi       int
	dark      bool
	accent    color
	d         IPDialog
	w, h      int
	frame     *dib
	ipAuto    bool
	dnsAuto   bool
	fields    []dlgField
	focus     int    // the text box being typed into, or -1
	hot       string // the control under the pointer
	pressed   string // the control the left button went down on
	note      string
	noteErr   bool
	busy      bool
	caretOn   bool
	tracking  bool
	ctl       map[string]rect // the switches' halves and the buttons, by name
	titleY    [2]int
	headY     [2]int
	noteY     int
	footerTop int

	// Animation, all from 0 to 1, moved on by timerDlgAnim.
	hover   map[string]float64 // each control's hover highlight
	press   map[string]float64 // and its pressed look
	focused []float64          // each text box's focus
	pill    [2]float64         // where each switch's highlight is: 0 on Automatic, 1 on Manual
	animAt  time.Time          // when the animations last moved; zero when all have arrived
	openAt  time.Time          // when the window's fade-in began
}

var (
	dlg        *dialog // only the menu thread touches it
	dlgClass   *uint16
	dlgProcPtr uintptr
	pSetCursor = user32.NewProc("SetCursor")
)

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// openDialog is wmAppDialog on the menu thread.
func openDialog() {
	dlgMu.Lock()
	d := dlgPending
	dlgPending = nil
	dlgMu.Unlock()
	if d == nil {
		return
	}
	if dlg != nil {
		closeDialog()
	}
	if dlgClass == nil {
		dlgClass, _ = windows.UTF16PtrFromString("NetMergeIPSettings")
		dlgProcPtr = windows.NewCallback(dialogProc)
		arrow, _, _ := pLoadCursor.Call(0, 32512)
		wc := wndClassEx{proc: dlgProcPtr, inst: hInst, cursor: arrow, className: uintptr(unsafe.Pointer(dlgClass))}
		wc.size = uint32(unsafe.Sizeof(wc))
		pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))
	}
	g := newDialog(*d, isDark())

	var pt point
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	mon, _, _ := pMonitorFromPoint.Call(uintptr(uint32(pt.x))|uintptr(uint32(pt.y))<<32, 2)
	mi := monitorInfo{}
	mi.size = uint32(unsafe.Sizeof(mi))
	pGetMonitorInfo.Call(mon, uintptr(unsafe.Pointer(&mi)))
	var dx, dy uint32
	if r, _, _ := pGetDpiForMonitor.Call(mon, 0, uintptr(unsafe.Pointer(&dx)), uintptr(unsafe.Pointer(&dy))); r == 0 && dx > 0 {
		g.dpi = int(dx)
	}
	g.layout()
	x := int(mi.work.left) + (int(mi.work.right-mi.work.left)-g.w)/2
	y := int(mi.work.top) + (int(mi.work.bottom-mi.work.top)-g.h)/2

	title, _ := windows.UTF16PtrFromString(strings.TrimSpace(d.Title + " - " + d.Subtitle))
	g.hwnd, _, _ = pCreateWindowEx.Call(wsExAppWindow|wsExLayered, uintptr(unsafe.Pointer(dlgClass)), uintptr(unsafe.Pointer(title)),
		wsPopup|wsThickFrame|wsSysMenu|wsMinimizeBox, uintptr(int32(x)), uintptr(int32(y)), uintptr(g.w), uintptr(g.h), 0, 0, hInst, 0)
	if g.hwnd == 0 {
		return
	}
	dlg = g
	setAlpha(g.hwnd, 0)
	applyBackdrop(g.hwnd, g.dark, false) // the menu's acrylic: DWM's, under the palette's base layer
	g.frame = newDIB(g.w, g.h)
	pSetWindowPos.Call(g.hwnd, 0, uintptr(int32(x)), uintptr(int32(y)), uintptr(g.w), uintptr(g.h), swpFrameChanged|swpNoZOrder)
	if d.FocusDNS && !g.dnsAuto {
		g.setFocus(3)
	} else if !g.ipAuto {
		g.setFocus(0)
	}
	for i := range g.focused { // it opens with its focus already shown, not fading in
		g.focused[i] = b2f(i == g.focus)
	}
	pShowWindow.Call(g.hwnd, swShow)
	pSetForegroundWindow.Call(g.hwnd)
	pUpdateWindow.Call(g.hwnd)
	startFadeIn(g.hwnd, &g.openAt)
}

func newDialog(d IPDialog, dark bool) *dialog {
	g := &dialog{d: d, ipAuto: d.IPAuto, dnsAuto: d.DNSAuto, focus: -1, dpi: baseDPI, dark: dark,
		hover: map[string]float64{}, press: map[string]float64{}}
	g.accent = accentColor(dark, paletteFor(dark).accent)
	g.fields = []dlgField{
		{label: "IP address", hint: "192.168.1.50", buf: []rune(d.IP)},
		{label: "Subnet mask", hint: "255.255.255.0", buf: []rune(d.Mask)},
		{label: "Gateway", hint: "192.168.1.1", buf: []rune(d.Gateway)},
		{label: "Preferred DNS", hint: "1.1.1.1", buf: []rune(d.DNS1), dns: true},
		{label: "Alternate DNS", hint: "Optional", buf: []rune(d.DNS2), dns: true},
	}
	g.focused = make([]float64, len(g.fields))
	g.pill = [2]float64{1 - b2f(g.ipAuto), 1 - b2f(g.dnsAuto)}
	return g
}

func (g *dialog) p(d float64) int { return px(d, g.dpi) }

// layout places everything at the window's DPI.
func (g *dialog) layout() {
	p := g.p
	g.w = p(dlgW)
	left, right := p(dlgPad), g.w-p(dlgPad)
	y := p(20)
	g.titleY = [2]int{y, y + p(dlgTitleH)}
	y += p(dlgTitleH) + p(dlgSubtitleH) + p(dlgSectionGap)
	g.ctl = map[string]rect{}
	section := func(i int, segName string) {
		g.headY[i] = y
		y += p(dlgHeadingH) + p(4)
		mid := (left + right) / 2
		g.ctl[segName+"Auto"] = rect{left, y, mid, y + p(dlgCtl)}
		g.ctl[segName+"Manual"] = rect{mid, y, right, y + p(dlgCtl)}
		y += p(dlgCtl) + p(12)
	}
	section(0, "ip")
	for i := 0; i < 3; i++ {
		g.fields[i].box = rect{left + p(dlgLabelW), y, right, y + p(dlgCtl)}
		y += p(dlgRowStep)
	}
	y += p(dlgSectionGap) - p(dlgRowStep-dlgCtl)
	section(1, "dns")
	for i := 3; i < 5; i++ {
		g.fields[i].box = rect{left + p(dlgLabelW), y, right, y + p(dlgCtl)}
		y += p(dlgRowStep)
	}
	g.noteY = y
	y += p(dlgNoteH) + p(8)
	g.footerTop = y
	by := y + p(dlgPad)
	bw := (right - left - p(dlgButtonGap)) / 2
	g.ctl["save"] = rect{left, by, left + bw, by + p(dlgCtl)}
	g.ctl["cancel"] = rect{right - bw, by, right, by + p(dlgCtl)}
	g.h = y + p(dlgFooterH)
}

func (g *dialog) enabled(i int) bool {
	if g.busy {
		return false
	}
	if g.fields[i].dns {
		return !g.dnsAuto
	}
	return !g.ipAuto
}

// live reports whether a control answers the pointer now.
func (g *dialog) live(id string) bool {
	switch {
	case id == "":
		return false
	case id == "cancel":
		return true
	case g.busy:
		return false
	case strings.HasPrefix(id, "f"):
		return g.enabled(int(id[1] - '0'))
	}
	return true
}

func (g *dialog) invalidate() {
	if g.hwnd != 0 {
		pInvalidateRect.Call(g.hwnd, 0, 0)
	}
}

// animate sets the animations moving towards the dialog's state.
func (g *dialog) animate() {
	if g.hwnd != 0 && g.animAt.IsZero() {
		g.animAt = time.Now()
		pSetTimer.Call(g.hwnd, timerDlgAnim, fadeTickMs, 0)
	}
	g.invalidate()
}

// animTick moves every animation on by the time that has passed, and stops once all have arrived.
func (g *dialog) animTick() {
	now := time.Now()
	dt := float64(now.Sub(g.animAt).Microseconds()) / 1000
	g.animAt = now
	moving := false
	step := func(cur, target, ms float64) float64 {
		var v float64
		if s := dt / ms; cur < target {
			v = math.Min(cur+s, target)
		} else {
			v = math.Max(cur-s, target)
		}
		moving = moving || v != target
		return v
	}
	ids := []string{"ipAuto", "ipManual", "dnsAuto", "dnsManual", "save", "cancel", "f0", "f1", "f2", "f3", "f4"}
	for _, id := range ids {
		live := g.live(id)
		g.hover[id] = step(g.hover[id], b2f(live && g.hot == id), hoverFadeMs)
		g.press[id] = step(g.press[id], b2f(live && g.hot == id && g.pressed == id), hoverFadeMs)
	}
	for i := range g.focused {
		g.focused[i] = step(g.focused[i], b2f(i == g.focus), hoverFadeMs)
	}
	g.pill[0] = step(g.pill[0], 1-b2f(g.ipAuto), pillMs)
	g.pill[1] = step(g.pill[1], 1-b2f(g.dnsAuto), pillMs)
	if !moving {
		pKillTimer.Call(g.hwnd, timerDlgAnim)
		g.animAt = time.Time{}
	}
	g.invalidate()
}

func (g *dialog) setFocus(i int) {
	if i >= 0 && !g.enabled(i) {
		i = -1
	}
	g.focus, g.caretOn = i, true
	if g.hwnd == 0 {
		return
	}
	pKillTimer.Call(g.hwnd, timerDlgCaret)
	if i >= 0 {
		if blink, _, _ := pGetCaretBlinkTime.Call(); blink != 0 && uint32(blink) != 0xFFFFFFFF {
			pSetTimer.Call(g.hwnd, timerDlgCaret, blink, 0)
		}
	}
	g.animate()
}

// tab moves to the next text box that can be typed into, or back with Shift.
func (g *dialog) tab(back bool) {
	n := len(g.fields)
	i := g.focus
	for range n {
		if back {
			i = (i - 1 + n) % n
		} else {
			i = (i + 1) % n
		}
		if i >= 0 && g.enabled(i) {
			g.setFocus(i)
			return
		}
	}
}

func (g *dialog) values() IPValues {
	s := func(i int) string { return strings.TrimSpace(string(g.fields[i].buf)) }
	return IPValues{IPAuto: g.ipAuto, IP: s(0), Mask: s(1), Gateway: s(2), DNSAuto: g.dnsAuto, DNS1: s(3), DNS2: s(4)}
}

func (g *dialog) save() {
	if g.busy {
		return
	}
	v := g.values()
	if g.d.Validate != nil {
		if msg := g.d.Validate(v); msg != "" {
			g.note, g.noteErr = msg, true
			g.invalidate()
			return
		}
	}
	g.busy, g.note, g.noteErr = true, "Applying…", false
	g.setFocus(-1)
	if g.d.Submit != nil {
		g.d.Submit(v)
	} else {
		closeDialog()
	}
}

// dialogDone is wmAppDialogDone on the menu thread.
func dialogDone() {
	dlgMu.Lock()
	e := dlgDone
	dlgDone = nil
	dlgMu.Unlock()
	if e == nil || dlg == nil {
		return
	}
	if *e == "" {
		closeDialog()
		return
	}
	dlg.busy, dlg.note, dlg.noteErr = false, *e, true
	dlg.animate()
}

// closeDialog fades the window out and then destroys it.
func closeDialog() {
	g := dlg
	if g == nil {
		return
	}
	dlg = nil
	frame := g.frame
	from := 0.0
	if !g.openAt.IsZero() {
		from = easeOut(float64(time.Since(g.openAt).Microseconds()) / 1000 / openFadeMs)
	}
	fadeOut(g.hwnd, from, func() { frame.free() })
}

// The window's colours, after WinUI's text box, buttons and dialog footer.
type dlgColors struct {
	fieldRest, fieldHover, fieldFocus, line  color
	btn, btnHover, btnPressed, border        color // border: WinUI's ControlStrokeColorDefault
	footer, onAccent, critical, segBack, seg color
}

func dlgColorsFor(dark bool) dlgColors {
	if dark {
		return dlgColors{
			fieldRest: color{255, 255, 255, 0.0605}, fieldHover: color{255, 255, 255, 0.0837}, fieldFocus: color{30, 30, 30, 0.7},
			line: color{255, 255, 255, 0.54},
			btn:  color{255, 255, 255, 0.0605}, btnHover: color{255, 255, 255, 0.0837}, btnPressed: color{255, 255, 255, 0.0326},
			border: color{255, 255, 255, 0.0698},
			footer: color{0, 0, 0, 0.18}, onAccent: color{0, 0, 0, 1}, critical: color{255, 153, 164, 1},
			segBack: color{255, 255, 255, 0.04}, seg: color{255, 255, 255, 0.06},
		}
	}
	return dlgColors{
		fieldRest: color{255, 255, 255, 0.7}, fieldHover: color{249, 249, 249, 0.5}, fieldFocus: color{255, 255, 255, 1},
		line: color{0, 0, 0, 0.45},
		btn:  color{255, 255, 255, 0.7}, btnHover: color{249, 249, 249, 0.5}, btnPressed: color{249, 249, 249, 0.3},
		border: color{0, 0, 0, 0.0578},
		footer: color{0, 0, 0, 0.03}, onAccent: color{255, 255, 255, 1}, critical: color{196, 43, 28, 1},
		segBack: color{0, 0, 0, 0.04}, seg: color{0, 0, 0, 0.05},
	}
}

// mix is a colour t of the way from a to b, opacity included.
func mix(a, b color, t float64) color {
	t = math.Min(math.Max(t, 0), 1)
	ch := func(x, y uint8) uint8 { return uint8(math.Round(float64(x) + (float64(y)-float64(x))*t)) }
	return color{ch(a.r, b.r), ch(a.g, b.g), ch(a.b, b.b), a.a + (b.a-a.a)*t}
}

func lerpInt(a, b int, t float64) int { return a + int(math.Round(float64(b-a)*t)) }

// smooth is the switch highlight's curve: it eases out of one half and into the other.
func smooth(t float64) float64 {
	t = math.Min(math.Max(t, 0), 1)
	return t * t * (3 - 2*t)
}

// pillRect is where a switch's accent highlight is, pos of the way from Automatic to Manual.
func (g *dialog) pillRect(name string, pos float64) rect {
	in := g.p(dlgSegInset)
	a, m := g.ctl[name+"Auto"], g.ctl[name+"Manual"]
	e := smooth(pos)
	return rect{lerpInt(a.left+in, m.left+in, e), a.top + in, lerpInt(a.right-in, m.right-in, e), a.bottom - in}
}

func (g *dialog) pillFill() color {
	fill := g.accent
	if g.busy {
		fill.a = 0.5
	}
	return fill
}

func (g *dialog) render() {
	f := g.frame
	pal := paletteFor(g.dark)
	if !hasSystemBackdrop() { // the older acrylic is tinted when it is set up
		pal.base, pal.level = color{}, 0
	}
	c := dlgColorsFor(g.dark)
	if pal.level != 0 {
		f.fillLevel(pal.level, pal.base.a)
	} else {
		f.fill(pal.base)
	}
	radius := float64(dlgRadius) * float64(g.dpi) / baseDPI
	f.fillRoundRect(rect{0, g.footerTop, g.w, g.h}, 0, c.footer)
	f.fillRoundRect(rect{0, g.footerTop, g.w, g.footerTop + hairline(g.dpi)}, 0, pal.sep)

	// The switches: a track, a hover and press tint on each half, and the accent highlight sliding
	// between them.
	in := g.p(dlgSegInset)
	inset := func(r rect) rect { return rect{r.left + in, r.top + in, r.right - in, r.bottom - in} }
	seg := func(name string, pos float64) {
		a, m := g.ctl[name+"Auto"], g.ctl[name+"Manual"]
		f.fillRoundRect(rect{a.left, a.top, m.right, m.bottom}, radius, c.segBack)
		for _, id := range []string{name + "Auto", name + "Manual"} {
			if h, p := g.hover[id], g.press[id]; h+p > 0 {
				tint := c.seg
				tint.a *= 0.7*h + 0.6*p // a little deeper while pressed
				f.fillRoundRect(inset(g.ctl[id]), radius, tint)
			}
		}
		f.fillRoundRect(g.pillRect(name, pos), radius, g.pillFill())
	}
	seg("ip", g.pill[0])
	seg("dns", g.pill[1])

	for i, fl := range g.fields {
		b := fl.box
		on := g.enabled(i)
		id := "f" + string(rune('0'+i))
		fill := mix(c.fieldRest, c.fieldHover, g.hover[id])
		fill = mix(fill, c.fieldFocus, g.focused[i])
		if !on && g.focused[i] == 0 {
			fill.a *= 0.5
		}
		f.fillRoundRect(b, radius, fill)
		border := c.border
		if !on {
			border.a *= 0.5
		}
		f.strokeRoundRect(b, radius, float64(hairline(g.dpi)), border)
		in := int(radius / 2)
		if on {
			f.fillRoundRect(rect{b.left + in, b.bottom - hairline(g.dpi), b.right - in, b.bottom}, 0, c.line)
		}
		if t := g.focused[i]; t > 0 { // the accent underline thickens and fades in with focus
			acc := g.accent
			acc.a *= t
			h := lerpInt(hairline(g.dpi), g.p(dipEditLine), t)
			f.fillRoundRect(rect{b.left + in, b.bottom - h, b.right - in, b.bottom}, 0, acc)
		}
	}

	save, cancel := g.ctl["save"], g.ctl["cancel"]
	accentFill := g.accent
	accentFill.a = 1 - 0.1*g.hover["save"] - 0.1*g.press["save"] // WinUI: 90% on hover, 80% pressed
	if g.busy {
		accentFill.a = 0.5
	}
	f.fillRoundRect(save, radius, accentFill)
	f.fillRoundRect(cancel, radius, mix(mix(c.btn, c.btnHover, g.hover["cancel"]), c.btnPressed, g.press["cancel"]))
	f.strokeRoundRect(cancel, radius, float64(hairline(g.dpi)), c.border)

	initText()
	fs := formatsFor(g.dpi)
	pass := beginText(f)
	left, right := g.p(dlgPad), g.w-g.p(dlgPad)
	pass.draw(g.d.Title, fs.title, rect{left, g.titleY[0], right, g.titleY[1]}, pal.text)
	pass.draw(g.d.Subtitle, fs.text, rect{left, g.titleY[1], right, g.titleY[1] + g.p(dlgSubtitleH)}, pal.muted)
	for i, h := range [2]string{"IP assignment", "DNS servers"} {
		pass.draw(h, fs.strong, rect{left, g.headY[i], right, g.headY[i] + g.p(dlgHeadingH)}, pal.text)
	}
	// The captions are drawn twice: in the on-accent colour inside the highlight and in the text
	// colour outside it, so as it slides each letter changes colour exactly where it passes.
	segText := func(name, autoText string, pos float64) {
		a, m := g.ctl[name+"Auto"], g.ctl[name+"Manual"]
		pill := g.pillRect(name, pos)
		onAccent := c.onAccent
		if g.busy {
			onAccent = mix(pal.text, c.onAccent, 0.5)
		}
		for _, part := range []struct {
			clip rect
			ink  color
		}{
			{rect{a.left, a.top, pill.left, a.bottom}, pal.text},
			{rect{pill.right, a.top, m.right, a.bottom}, pal.text},
			{pill, onAccent},
		} {
			if part.clip.left >= part.clip.right {
				continue
			}
			pass.clip(part.clip)
			pass.draw(autoText, fs.center, a, part.ink)
			pass.draw("Manual", fs.center, m, part.ink)
			pass.unclip()
		}
	}
	segText("ip", "Automatic (DHCP)", g.pill[0])
	segText("dns", "Automatic", g.pill[1])
	tw := textWidthAt(g.dpi)
	for i, fl := range g.fields {
		on := g.enabled(i)
		ink := pal.text
		if !on {
			ink = pal.muted
		}
		pass.draw(fl.label, fs.text, rect{left, fl.box.top, fl.box.left - g.p(8), fl.box.bottom}, ink)
		tb := rect{fl.box.left + g.p(dlgTextPad), fl.box.top, fl.box.right - g.p(dlgTextPad), fl.box.bottom}
		if len(fl.buf) == 0 {
			if on {
				pass.draw(fl.hint, fs.text, tb, pal.muted)
			}
		} else {
			pass.draw(string(fl.buf), fs.text, tb, ink)
		}
	}
	note, noteInk := g.note, pal.muted
	if g.noteErr {
		noteInk = c.critical
	} else if note == "" && g.dnsAuto {
		note = g.d.DNSAutoNote
	}
	pass.draw(note, fs.wrap, rect{left, g.noteY, right, g.noteY + g.p(dlgNoteH)}, noteInk)
	saveText, saveInk := "Save", c.onAccent
	saveInk.a = 1 - 0.3*g.press["save"] // WinUI's secondary on-accent text while pressed
	if g.busy {
		saveText = "Saving…"
	}
	pass.draw(saveText, fs.center, save, saveInk)
	pass.draw("Cancel", fs.center, cancel, mix(pal.text, pal.muted, g.press["cancel"]))
	pass.end()
	pGdiFlush.Call()
	if g.focus >= 0 && g.caretOn {
		fl := g.fields[g.focus]
		x := fl.box.left + g.p(dlgTextPad)
		if len(fl.buf) > 0 {
			x += tw(string(fl.buf))
		}
		h := g.p(dipCaretH)
		y := fl.box.top + (fl.box.bottom-fl.box.top-h)/2
		f.fillRoundRect(rect{x, y, x + hairline(g.dpi), y + h}, 0, pal.text)
	}
}

// at is the control at (x, y) in the window: a switch half, a button or "f<n>" for a text box.
func (g *dialog) at(x, y int) string {
	for id, r := range g.ctl {
		if r.contains(x, y) {
			return id
		}
	}
	for i, fl := range g.fields {
		if fl.box.contains(x, y) {
			return "f" + string(rune('0'+i))
		}
	}
	return ""
}

func (g *dialog) click(id string) {
	if !g.live(id) {
		return
	}
	switch id {
	case "ipAuto", "ipManual":
		g.ipAuto = id == "ipAuto"
		g.note, g.noteErr = "", false
		if !g.ipAuto {
			g.setFocus(0)
		} else if g.focus >= 0 && !g.fields[g.focus].dns {
			g.setFocus(-1)
		}
	case "dnsAuto", "dnsManual":
		g.dnsAuto = id == "dnsAuto"
		g.note, g.noteErr = "", false
		if !g.dnsAuto {
			g.setFocus(3)
		} else if g.focus >= 0 && g.fields[g.focus].dns {
			g.setFocus(-1)
		}
	case "save":
		g.save()
	case "cancel":
		closeDialog()
		return
	default:
		g.setFocus(int(id[1] - '0'))
	}
	if dlg == g {
		g.animate()
	}
}

// typed is one UTF-16 unit typed into the focused text box. Only what an address can hold gets in.
func (g *dialog) typed(c uint16) {
	if g.focus < 0 {
		return
	}
	fl := &g.fields[g.focus]
	put := func(r rune) {
		if len(fl.buf) < dlgMaxRunes && (unicode.IsDigit(r) || strings.ContainsRune(".:/abcdefABCDEF%", r)) {
			fl.buf = append(fl.buf, r)
		}
	}
	switch {
	case c == 0x08:
		if n := len(fl.buf); n > 0 {
			fl.buf = fl.buf[:n-1]
		}
	case c == 0x7F: // Ctrl+Backspace clears the box
		fl.buf = nil
	case c == 0x16: // Ctrl+V
		for _, r := range strings.TrimSpace(clipboardText()) {
			put(r)
		}
	case c < 0x20, c >= 0xD800 && c < 0xE000: // control keys; nothing an address holds is a surrogate
		return
	default:
		put(rune(c))
	}
	if g.noteErr {
		g.note, g.noteErr = "", false
	}
	g.caretOn = true
	g.invalidate()
}

func (g *dialog) clientPoint(screenX, screenY int) (int, int) {
	var r rect32
	pGetWindowRect.Call(g.hwnd, uintptr(unsafe.Pointer(&r)))
	return screenX - int(r.left), screenY - int(r.top)
}

// setHot moves the hover to another control, and the animations follow.
func (g *dialog) setHot(id string) {
	if id != g.hot {
		g.hot = id
		g.animate()
	}
}

func dialogProc(hwnd, message, wParam, lParam uintptr) uintptr {
	g := dlg
	if g != nil && g.hwnd != hwnd {
		g = nil // a window still fading out after it was closed
	}
	switch message {
	case wmNCCalcSize:
		if wParam != 0 {
			return 0 // all client: the thick frame is only there for DWM's backdrop, corners and shadow
		}
	case wmNCHitTest:
		if g != nil {
			if x, y := g.clientPoint(int(int16(lParam)), int(int16(lParam>>16))); g.at(x, y) == "" {
				return htCaption // the window is dragged by anything that isn't a control
			}
		}
		return htClient
	case wmNCPaint:
		return 0
	case wmNCActivate:
		r, _, _ := pDefWindowProc.Call(hwnd, message, wParam, ^uintptr(0)) // no frame redraw over the window
		return r
	case wmEraseBkgnd:
		return 1
	case wmPaint:
		var ps paintStruct
		dc, _, _ := pBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		if g != nil && g.frame != nil {
			g.render()
			const srcCopy = 0x00CC0020
			pBitBlt.Call(dc, 0, 0, uintptr(g.w), uintptr(g.h), g.frame.dc, 0, 0, srcCopy)
		}
		pEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		return 0
	case wmSetCursor:
		if g != nil && lParam&0xFFFF == htClient {
			var pt point
			pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
			if id := g.at(g.clientPoint(int(pt.x), int(pt.y))); strings.HasPrefix(id, "f") && g.live(id) {
				beam, _, _ := pLoadCursor.Call(0, 32513)
				pSetCursor.Call(beam)
				return 1
			}
		}
	case wmMouseMove:
		if g != nil {
			if !g.tracking {
				tm := trackMouse{flags: tmeLeave, hwnd: hwnd}
				tm.size = uint32(unsafe.Sizeof(tm))
				pTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tm)))
				g.tracking = true
			}
			g.setHot(g.at(int(int16(lParam)), int(int16(lParam>>16))))
		}
		return 0
	case wmMouseLeave:
		if g != nil {
			g.tracking = false
			g.setHot("")
		}
		return 0
	case wmLButtonDown:
		if g != nil {
			id := g.at(int(int16(lParam)), int(int16(lParam>>16)))
			g.pressed = id
			if strings.HasPrefix(id, "f") {
				g.click(id) // a text box takes the focus as the button goes down
			}
			g.animate()
		}
		return 0
	case wmLButtonUp:
		if g != nil {
			id := g.at(int(int16(lParam)), int(int16(lParam>>16)))
			pressed := g.pressed
			g.pressed = ""
			g.animate()
			if id != "" && id == pressed && !strings.HasPrefix(id, "f") {
				g.click(id)
			}
		}
		return 0
	case wmKeyDown:
		if g != nil {
			switch wParam {
			case vkTab:
				s, _, _ := pGetAsyncKeyState.Call(vkShift)
				g.tab(s&0x8000 != 0)
			case vkReturn:
				g.save()
			case vkEscape:
				closeDialog()
			}
		}
		return 0
	case wmChar:
		if g != nil && !g.busy {
			g.typed(uint16(wParam))
		}
		return 0
	case wmTimer:
		if g == nil {
			return 0
		}
		switch wParam {
		case timerDlgCaret:
			g.caretOn = !g.caretOn
			g.invalidate()
		case timerDlgAnim:
			g.animTick()
		case timerOpen:
			a := easeOut(float64(time.Since(g.openAt).Microseconds()) / 1000 / openFadeMs)
			setAlpha(hwnd, a)
			if a >= 1 {
				pKillTimer.Call(hwnd, timerOpen)
			}
		}
		return 0
	case wmDPIChanged:
		if g != nil {
			g.dpi = int(wParam & 0xFFFF)
			g.layout()
			s := (*rect32)(unsafe.Add(unsafe.Pointer(nil), lParam)) // Windows' memory, not Go's
			g.frame.free()
			g.frame = newDIB(g.w, g.h)
			pSetWindowPos.Call(hwnd, 0, uintptr(s.left), uintptr(s.top), uintptr(g.w), uintptr(g.h), swpNoZOrder|swpNoActivate)
			g.invalidate()
		}
		return 0
	case wmClose:
		if g != nil {
			closeDialog()
		}
		return 0
	}
	r, _, _ := pDefWindowProc.Call(hwnd, message, wParam, lParam)
	return r
}
