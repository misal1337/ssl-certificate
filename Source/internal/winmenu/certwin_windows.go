package winmenu

import (
	"math"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The SSL Certificate window: the app's only window, drawn like the IP settings window (the menu's
// acrylic, DirectWrite text over a premultiplied DIB, WinUI's controls with their fades). It has two
// views: the main one (domain, certificate status, the two big buttons, what is happening) and a
// question that takes its place while the app needs an answer. It runs on the menu thread; the app
// talks to it from its own goroutines through the functions below.

// CertApp is what the window opens with.
type CertApp struct {
	Title, Subtitle string
	Domain          string
	Get, Install    func()       // the two big buttons; each runs on its own goroutine
	Token           func()       // the footer's DNS provider button, on its own goroutine
	Account         func()       // the footer's account button (see SetAccountButton), on its own goroutine
	DomainInfo      func()       // the (i) beside the domain: what its DNS provider needs
	AuthorityInfo   func()       // the (i) beside the authority: what it needs
	Authority       string       // shown in the Authority drop-down; clicking it opens the menu's items
	Folder          string       // the certificates' folder's name, in the card's heading
	OpenFolder      func()       // the card's folder button
	Update          func()       // the update button in the title row, on its own goroutine
	DomainChanged   func(string) // the domain box changed; on its own goroutine
	Closed          func()       // the window has gone
}

// Status tones for the certificate line.
const (
	ToneMuted = iota
	ToneGood
	ToneWarn
	ToneBad
)

// Question is what Ask shows in place of the main view.
type Question struct {
	Title, Text string
	Buttons     []string // the first is the accent one; Esc picks the last
	Input       string   // a text box's label, or "" for none
	Hint        string   // the empty box's grey hint
	Secret      bool     // the box shows dots
	Value       string   // what the box starts with

	// A drop-down list in place of the box: Label names it, Choice is the one picked at first. AskChoice
	// says which was picked.
	Label   string
	Choices []string
	Choice  int
}

type answer struct {
	button int
	text   string
	pick   int
}

var (
	certMu      sync.Mutex
	certPending *CertApp
	certState   struct {
		authority  string
		accountBtn string
		caLocked   bool
		status     string
		tone       int
		log        []string
		busy       bool
		updNew     bool
		dirty      bool
		domain     string
		q          *Question
		qReply     chan answer
		qNew       bool
		running    bool
	}
)

const (
	wmAppCert       = 0x8005
	wmAppCertUpdate = 0x8006
)

// ShowCertApp opens the window. Any goroutine can call it.
func ShowCertApp(a CertApp) {
	certMu.Lock()
	certPending = &a
	certState.domain = a.Domain
	if certState.authority == "" {
		certState.authority = a.Authority
	}
	certState.running = true
	certMu.Unlock()
	pPostMessage.Call(ctlHwnd.Load(), wmAppCert, 0, 0)
}

func certChanged() {
	certMu.Lock()
	queued := certState.dirty
	certState.dirty = true
	certMu.Unlock()
	if !queued {
		pPostMessage.Call(ctlHwnd.Load(), wmAppCertUpdate, 0, 0)
	}
}

// WindowHandle is the window's HWND, to own the app's dialogs (0 before it opens).
func WindowHandle() uintptr {
	certMu.Lock()
	defer certMu.Unlock()
	return certHwnd
}

var certHwnd uintptr // guarded by certMu

// SetAuthority shows the authority picked; locked greys the drop-down (test mode has only one).
func SetAuthority(name string, locked bool) {
	certMu.Lock()
	certState.authority, certState.caLocked = name, locked
	certMu.Unlock()
	certChanged()
}

// SetAccountButton names the footer's middle button; "" hides it.
func SetAccountButton(text string) {
	certMu.Lock()
	certState.accountBtn = text
	certMu.Unlock()
	certChanged()
}

// SetCertStatus sets the line under "Certificate in this folder".
func SetCertStatus(line string, tone int) {
	certMu.Lock()
	certState.status, certState.tone = line, tone
	certMu.Unlock()
	certChanged()
}

// Log adds a line to what the window shows is happening; ClearLog empties it.
func Log(line string) {
	certMu.Lock()
	certState.log = append(certState.log, line)
	if len(certState.log) > 50 {
		certState.log = certState.log[len(certState.log)-50:]
	}
	certMu.Unlock()
	certChanged()
}

func ClearLog() {
	certMu.Lock()
	certState.log = nil
	certMu.Unlock()
	certChanged()
}

// SetBusy greys the buttons and the domain box while a job runs.
func SetBusy(b bool) {
	certMu.Lock()
	certState.busy = b
	certMu.Unlock()
	certChanged()
}

// SetUpdateAvailable puts the accent dot on the update button: a newer version is out.
func SetUpdateAvailable(b bool) {
	certMu.Lock()
	certState.updNew = b
	certMu.Unlock()
	certChanged()
}

// Domain is what the domain box holds now.
func Domain() string {
	certMu.Lock()
	defer certMu.Unlock()
	return BaseDomain(certState.domain)
}

// BaseDomain is a domain without a leading wildcard: "*.example.com" and "example.com" give
// "example.com". The certificate for it covers both names.
func BaseDomain(d string) string {
	return strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(d), "*"), ".")
}

// Ask shows a question in the window and waits for the answer: the button's index (-1 when the
// window closed) and what was typed in the box. Call it from the app's goroutines, never the menu's.
func Ask(q Question) (int, string) {
	a := ask(q)
	return a.button, a.text
}

// AskChoice shows a question with a drop-down list (q.Choices) and says which button closed it (-1 when
// the window closed) and which choice was picked.
func AskChoice(q Question) (int, int) {
	a := ask(q)
	return a.button, a.pick
}

func ask(q Question) answer {
	reply := make(chan answer, 1)
	certMu.Lock()
	if !certState.running {
		certMu.Unlock()
		return answer{button: -1}
	}
	certState.q, certState.qReply, certState.qNew = &q, reply, true
	certMu.Unlock()
	certChanged()
	return <-reply
}

// Sizes in dips.
const (
	cwW        = 480.0
	cwBigH     = 64.0
	cwCardH    = 56.0
	cwLogLines = 5
	cwLineH    = 20.0
	cwLabelW   = 72.0
	cwFooterBW = 136.0
	cwCloseW   = 112.0
	cwTextMax  = 256
)

type certWin struct {
	hwnd      uintptr
	dpi       int
	dark      bool
	accent    color
	app       CertApp
	w, h      int
	frame     *dib
	ctl       map[string]rect
	hot       string
	pressed   string
	tracking  bool
	caretOn   bool
	focus     string // "domain", "input", "qtext" (the question's text, selectable) or ""
	domain    textField
	input     textField
	note      textField // the question's text: read-only, only its selection is used
	dragging  string    // the box or text a mouse drag is selecting in
	clk       clicks
	pick      int   // the question's drop-down: the choice picked
	selBg     color // a selection's background
	footerTop int
	titleY    int
	coverY    int
	cardY     int
	logY      int
	qTextY    int
	qInputY   int

	// From certState, copied on the menu thread.
	authority  string
	accountBtn string
	caLocked   bool
	status     string
	tone       int
	log        []string
	busy       bool
	updNew     bool
	q          *Question
	qReply     chan answer

	hover, press map[string]float64
	focused      map[string]float64
	animAt       time.Time
	openAt       time.Time
}

var (
	cw           *certWin
	cwClass      *uint16
	cwProcPtr    uintptr
	pExtractIcon = windows.NewLazySystemDLL("shell32.dll").NewProc("ExtractIconExW")
	pSendMessage = user32.NewProc("SendMessageW")
)

func (g *certWin) p(d float64) int { return px(d, g.dpi) }

// openCert is wmAppCert on the menu thread.
func openCert() {
	certMu.Lock()
	a := certPending
	certPending = nil
	certMu.Unlock()
	if a == nil || cw != nil {
		return
	}
	if cwClass == nil {
		cwClass, _ = windows.UTF16PtrFromString("SSLCertificateWindow")
		cwProcPtr = windows.NewCallback(certProc)
		arrow, _, _ := pLoadCursor.Call(0, 32512)
		wc := wndClassEx{proc: cwProcPtr, inst: hInst, cursor: arrow, className: uintptr(unsafe.Pointer(cwClass))}
		wc.size = uint32(unsafe.Sizeof(wc))
		pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))
	}
	g := &certWin{app: *a, dpi: baseDPI, dark: isDark(),
		hover: map[string]float64{}, press: map[string]float64{}, focused: map[string]float64{}}
	g.domain.set(a.Domain)
	g.accent = accentColor(g.dark, paletteFor(g.dark).accent)
	g.selBg = selectionColor()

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
	title, _ := windows.UTF16PtrFromString(a.Title)
	g.hwnd, _, _ = pCreateWindowEx.Call(wsExAppWindow|wsExLayered, uintptr(unsafe.Pointer(cwClass)), uintptr(unsafe.Pointer(title)),
		wsPopup|wsThickFrame|wsSysMenu|wsMinimizeBox, uintptr(int32(x)), uintptr(int32(y)), uintptr(g.w), uintptr(g.h), 0, 0, hInst, 0)
	if g.hwnd == 0 {
		return
	}
	cw = g
	certMu.Lock()
	certHwnd = g.hwnd
	certMu.Unlock()
	if exe, err := os.Executable(); err == nil { // the exe's own icon on the taskbar and Alt+Tab
		p, _ := windows.UTF16PtrFromString(exe)
		var large, small uintptr
		pExtractIcon.Call(uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&large)), uintptr(unsafe.Pointer(&small)), 1)
		const wmSetIcon = 0x0080
		if large != 0 {
			pSendMessage.Call(g.hwnd, wmSetIcon, 1, large)
		}
		if small != 0 {
			pSendMessage.Call(g.hwnd, wmSetIcon, 0, small)
		}
	}
	setAlpha(g.hwnd, 0)
	applyBackdrop(g.hwnd, g.dark, false)
	g.frame = newDIB(g.w, g.h)
	pSetWindowPos.Call(g.hwnd, 0, uintptr(int32(x)), uintptr(int32(y)), uintptr(g.w), uintptr(g.h), swpFrameChanged|swpNoZOrder)
	g.pull()
	pShowWindow.Call(g.hwnd, swShow)
	pSetForegroundWindow.Call(g.hwnd)
	pUpdateWindow.Call(g.hwnd)
	startFadeIn(g.hwnd, &g.openAt)
}

// pull copies the app's state into the window: wmAppCertUpdate.
func (g *certWin) pull() {
	certMu.Lock()
	certState.dirty = false
	g.status, g.tone, g.busy, g.updNew = certState.status, certState.tone, certState.busy, certState.updNew
	g.authority, g.caLocked = certState.authority, certState.caLocked
	relayout := g.accountBtn != certState.accountBtn
	g.accountBtn = certState.accountBtn
	g.log = append(g.log[:0], certState.log...)
	newQ := certState.qNew
	certState.qNew = false
	q, reply := certState.q, certState.qReply
	certMu.Unlock()
	if newQ {
		g.q, g.qReply = q, reply
		g.input.set(q.Value)
		g.pick = max(0, min(q.Choice, len(q.Choices)-1))
		g.note.set(q.Text)
		g.note.caret, g.note.anchor = 0, 0
		g.layout()
		if q.Input != "" {
			g.setFocus("input")
		} else {
			g.setFocus("")
		}
	} else if relayout {
		g.layout()
	}
	g.animate()
}

func (g *certWin) layout() {
	p := g.p
	g.w = p(cwW)
	left, right := p(dlgPad), g.w-p(dlgPad)
	g.ctl = map[string]rect{}
	y := p(20)
	g.titleY = y
	infoL := right - p(dlgCtl) // the (i) buttons: square, at the end of their rows
	g.ctl["update"] = rect{infoL, y, right, y + p(dlgCtl)}
	y += p(dlgTitleH) + p(dlgSubtitleH) + p(dlgSectionGap)
	g.ctl["domain"] = rect{left + p(cwLabelW), y, infoL - p(dlgButtonGap), y + p(dlgCtl)}
	g.ctl["dinfo"] = rect{infoL, y, right, y + p(dlgCtl)}
	y += p(dlgCtl) + p(4)
	g.coverY = y
	y += p(cwLineH) + p(8)
	g.ctl["ca"] = rect{left + p(cwLabelW), y, infoL - p(dlgButtonGap), y + p(dlgCtl)}
	g.ctl["cainfo"] = rect{infoL, y, right, y + p(dlgCtl)}
	y += p(dlgCtl) + p(dlgSectionGap)
	g.cardY = y
	g.ctl["folder"] = rect{right - p(12) - p(dlgCtl), y + (p(cwCardH)-p(dlgCtl))/2, right - p(12), y + (p(cwCardH)+p(dlgCtl))/2}
	y += p(cwCardH) + p(dlgSectionGap)
	g.ctl["get"] = rect{left, y, right, y + p(cwBigH)}
	y += p(cwBigH) + p(8)
	g.ctl["install"] = rect{left, y, right, y + p(cwBigH)}
	y += p(cwBigH) + p(dlgSectionGap)
	g.logY = y
	y += p(cwLineH*cwLogLines) + p(8)
	g.footerTop = y
	by := y + p(dlgPad)
	g.ctl["token"] = rect{left, by, left + p(cwFooterBW), by + p(dlgCtl)}
	if g.accountBtn != "" {
		x := left + p(cwFooterBW) + p(dlgButtonGap)
		g.ctl["account"] = rect{x, by, x + p(cwFooterBW), by + p(dlgCtl)}
	}
	g.ctl["close"] = rect{right - p(cwCloseW), by, right, by + p(dlgCtl)}
	g.h = y + p(dlgFooterH)

	// The question view uses the same window. Its buttons sit in the footer, right-aligned; its box
	// above the footer.
	g.qTextY = g.titleY + p(dlgTitleH) + p(12)
	g.qInputY = g.footerTop - p(dlgSectionGap) - p(dlgCtl)
	if g.q != nil {
		tw := textWidthAt(g.dpi)
		n := len(g.q.Buttons)
		widths := make([]int, n)
		fit := func(minW, pad int) int { // the buttons' total width with these sizes
			total := p(dlgButtonGap) * (n - 1)
			for i, b := range g.q.Buttons {
				widths[i] = max(minW, tw(b)+pad)
				total += widths[i]
			}
			return total
		}
		// WinUI's sizes when they fit; else snug to their text; else shared out evenly.
		if fit(p(96), p(32)) > right-left && fit(0, p(24)) > right-left {
			for i := range widths {
				widths[i] = (right - left - p(dlgButtonGap)*(n-1)) / n
			}
		}
		x := right
		for i := n - 1; i >= 0; i-- {
			g.ctl[qid(i)] = rect{x - widths[i], by, x, by + p(dlgCtl)}
			x -= widths[i] + p(dlgButtonGap)
		}
		if g.q.Input != "" {
			g.ctl["input"] = rect{left, g.qInputY, right, g.qInputY + p(dlgCtl)}
		} else if len(g.q.Choices) > 0 {
			g.ctl["qpick"] = rect{left, g.qInputY, right, g.qInputY + p(dlgCtl)}
		}
		// The text, as tall as its lines: it can be selected, and the space under it still drags the window.
		initText()
		if g.q.Text != "" && dwFactory != nil {
			r := g.noteRect()
			h := min(wrapHeight(g.q.Text, formatsFor(g.dpi).wrap, float64(r.right-r.left)), r.bottom-r.top)
			g.ctl["qtext"] = rect{r.left, r.top, r.right, r.top + h}
		}
	}
}

// noteRect is where the question's text is laid out: under the title, down to the box or the footer.
func (g *certWin) noteRect() rect {
	p := g.p
	bottom := g.footerTop - p(dlgSectionGap)
	if g.q != nil && (g.q.Input != "" || len(g.q.Choices) > 0) {
		bottom = g.qInputY - p(cwLineH) - p(8)
	}
	return rect{p(dlgPad), g.qTextY, g.w - p(dlgPad), bottom}
}

func qid(i int) string { return "q" + string(rune('0'+i)) }

// visible says which controls the current view has.
func (g *certWin) visible(id string) bool {
	q := strings.HasPrefix(id, "q") || id == "input"
	return (g.q != nil) == q
}

func (g *certWin) live(id string) bool {
	switch {
	case id == "" || !g.visible(id):
		return false
	case g.q != nil:
		return true
	case id == "ca":
		return !g.busy && !g.caLocked
	}
	return !g.busy
}

func (g *certWin) invalidate() {
	if g.hwnd != 0 {
		pInvalidateRect.Call(g.hwnd, 0, 0)
	}
}

func (g *certWin) animate() {
	if g.hwnd != 0 && g.animAt.IsZero() {
		g.animAt = time.Now()
		pSetTimer.Call(g.hwnd, timerDlgAnim, fadeTickMs, 0)
	}
	g.invalidate()
}

func (g *certWin) animTick() {
	now := time.Now()
	dt := float64(now.Sub(g.animAt).Microseconds()) / 1000
	g.animAt = now
	moving := false
	step := func(cur, target float64) float64 {
		var v float64
		if s := dt / hoverFadeMs; cur < target {
			v = math.Min(cur+s, target)
		} else {
			v = math.Max(cur-s, target)
		}
		moving = moving || v != target
		return v
	}
	for _, id := range []string{"domain", "dinfo", "ca", "cainfo", "folder", "update", "get", "install", "token", "account", "close", "input", "qpick", "q0", "q1", "q2", "q3"} {
		live := g.live(id)
		g.hover[id] = step(g.hover[id], b2f(live && g.hot == id))
		g.press[id] = step(g.press[id], b2f(live && g.hot == id && g.pressed == id))
		g.focused[id] = step(g.focused[id], b2f(g.focus == id))
	}
	if !moving {
		pKillTimer.Call(g.hwnd, timerDlgAnim)
		g.animAt = time.Time{}
	}
	g.invalidate()
}

func (g *certWin) setFocus(id string) {
	if id != "" && !g.live(id) {
		id = ""
	}
	g.focus, g.caretOn = id, true
	if g.hwnd == 0 {
		return
	}
	pKillTimer.Call(g.hwnd, timerDlgCaret)
	if id != "" {
		if blink, _, _ := pGetCaretBlinkTime.Call(); blink != 0 && uint32(blink) != 0xFFFFFFFF {
			pSetTimer.Call(g.hwnd, timerDlgCaret, blink, 0)
		}
	}
	g.animate()
}

func (g *certWin) at(x, y int) string {
	for id, r := range g.ctl {
		if g.visible(id) && r.contains(x, y) {
			return id
		}
	}
	return ""
}

// answer closes the question with a button (-1: the window is closing).
func (g *certWin) answer(i int) {
	if g.q == nil {
		return
	}
	reply, text, pick := g.qReply, strings.TrimSpace(g.input.text()), g.pick
	certMu.Lock()
	certState.q, certState.qReply = nil, nil
	certMu.Unlock()
	g.q, g.qReply = nil, nil
	g.input.set("")
	g.note.set("")
	g.dragging = ""
	g.layout()
	g.setFocus("")
	if reply != nil {
		reply <- answer{i, text, pick}
	}
}

func (g *certWin) click(id string) {
	if !g.live(id) {
		return
	}
	run := func(f func()) {
		if f != nil {
			go f()
		}
	}
	switch id {
	case "domain", "input", "qtext":
		g.setFocus(id)
	case "get":
		run(g.app.Get)
	case "install":
		run(g.app.Install)
	case "token":
		run(g.app.Token)
	case "account":
		run(g.app.Account)
	case "folder":
		run(g.app.OpenFolder)
	case "update":
		run(g.app.Update)
	case "dinfo":
		run(g.app.DomainInfo)
	case "cainfo":
		run(g.app.AuthorityInfo)
	case "ca": // the drop-down: the menu's items, under the box
		var wr rect32
		pGetWindowRect.Call(g.hwnd, uintptr(unsafe.Pointer(&wr)))
		b := g.ctl["ca"]
		g.setFocus("")
		PopupUnder(int(wr.left)+b.left, int(wr.top)+b.top, int(wr.left)+b.right, int(wr.top)+b.bottom)
	case "close":
		closeCert()
		return
	case "qpick": // the question's drop-down: its choices, under the box
		var wr rect32
		pGetWindowRect.Call(g.hwnd, uintptr(unsafe.Pointer(&wr)))
		b := g.ctl["qpick"]
		g.setFocus("")
		q := g.q
		var rows []*Item
		for i, c := range q.Choices {
			rows = append(rows, pickRow(c, i == g.pick, func() {
				if cw == g && g.q == q {
					g.pick = i
					g.invalidate()
				}
			}))
		}
		contextMenu(rows, rect{int(wr.left) + b.left, int(wr.top) + b.top, int(wr.left) + b.right, int(wr.top) + b.bottom})
	default: // q0 … q3
		g.answer(int(id[1] - '0'))
	}
	if cw == g {
		g.animate()
	}
}

// box is the edit state of a text box (or of the question's text), nil for anything else.
func (g *certWin) box(id string) *textField {
	switch id {
	case "domain":
		return &g.domain
	case "input":
		return &g.input
	case "qtext":
		return &g.note
	}
	return nil
}

// editable says whether typing changes the box: the question's text can only be selected.
func (g *certWin) editable(id string) bool { return id == "domain" || id == "input" }

// shown is what a box draws: dots for a secret.
func (g *certWin) shown(id string) []rune {
	e := g.box(id)
	if id == "input" && g.q != nil && g.q.Secret {
		return []rune(strings.Repeat("•", len(e.buf)))
	}
	return e.buf
}

// textRect is the part of a box its text goes in.
func (g *certWin) textRect(id string) rect {
	b := g.ctl[id]
	return rect{b.left + g.p(dlgTextPad), b.top, b.right - g.p(dlgTextPad), b.bottom}
}

// indexAt is the caret position nearest to x in a box, or to (x, y) in the question's text.
func (g *certWin) indexAt(id string, x, y int) int {
	if id == "qtext" {
		r := g.noteRect()
		pos := wrapHit(g.q.Text, formatsFor(g.dpi).wrap, float64(r.right-r.left), float64(r.bottom-r.top), x-r.left, y-r.top)
		return runeIndex(g.q.Text, pos)
	}
	tw := textWidthAt(g.dpi)
	s := g.shown(id)
	rel := x - g.textRect(id).left + g.box(id).scroll
	best, bestD := 0, abs(rel)
	for i := 1; i <= len(s); i++ {
		if d := abs(rel - tw(string(s[:i]))); d < bestD {
			best, bestD = i, d
		}
	}
	return best
}

// pointerDown is a left click on a box or the question's text: caret, Shift+click, double and triple
// click, and the start of a drag.
func (g *certWin) pointerDown(id string, x, y int) {
	e := g.box(id)
	g.click(id) // focus
	if g.focus != id {
		return
	}
	i := g.indexAt(id, x, y)
	switch g.clk.add(id, x, y) {
	case 2:
		e.anchor, e.caret = wordAt(e.buf, i)
		if id == "input" && g.q != nil && g.q.Secret {
			e.selectAll()
		}
	case 3:
		if id == "qtext" {
			e.anchor, e.caret = lineAt(e.buf, i)
		} else {
			e.selectAll()
		}
	default:
		e.moveTo(i, keyDown(vkShift))
		g.dragging = id
		pSetCapture.Call(g.hwnd)
	}
	g.caretOn = true
	g.invalidate()
}

// rightDown is a right click on a box or the question's text: it takes the focus and, outside the
// selection, moves the caret there (as Windows does), ready for the menu.
func (g *certWin) rightDown(id string, x, y int) {
	g.click(id)
	if g.focus != id {
		return
	}
	e := g.box(id)
	i := g.indexAt(id, x, y)
	if a, b := e.sel(); i < a || i > b || a == b {
		e.moveTo(i, false)
	}
	g.invalidate()
}

// contextMenu is the right-click menu of the focused box (or text): Cut, Copy, Paste, Select all.
// It opens under at, in screen pixels.
func (g *certWin) contextMenu(at rect) {
	id := g.focus
	e := g.box(id)
	if e == nil {
		return
	}
	secret := id == "input" && g.q != nil && g.q.Secret
	run := func(c uint16) func() {
		return func() {
			if cw == g && g.focus == id {
				g.typed(c)
				g.invalidate()
			}
		}
	}
	var rows []*Item
	if g.editable(id) {
		rows = append(rows, menuRow("Cut", e.hasSel() && !secret, run(0x18)))
	}
	rows = append(rows, menuRow("Copy", e.hasSel() && !secret, run(0x03)))
	if g.editable(id) {
		rows = append(rows, menuRow("Paste", clipboardText() != "", run(0x16)))
	}
	rows = append(rows, menuRow("", false, nil), menuRow("Select all", len(e.buf) > 0, run(0x01)))
	contextMenu(rows, at)
}

// edited tells the app the domain box changed.
func (g *certWin) edited(id string) {
	g.caretOn = true
	if id == "domain" {
		d := g.domain.text()
		certMu.Lock()
		certState.domain = d
		certMu.Unlock()
		if g.app.DomainChanged != nil {
			go g.app.DomainChanged(d)
		}
	}
	g.invalidate()
}

// putText inserts typed or pasted text into a box, keeping only what the box takes: a domain is
// lower case letters, digits, dots and dashes, with "*" only at its start ("*.example.com" means the same
// as "example.com" here, whose certificate covers both).
func (g *certWin) putText(id string, s string) {
	e := g.box(id)
	a, b := e.sel()
	room := cwTextMax - (len(e.buf) - (b - a))
	var keep []rune
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' { // pasted lines run on with a space, not glued together
			if len(keep) == 0 || keep[len(keep)-1] == ' ' || id == "domain" {
				continue
			}
			r = ' '
		}
		if len(keep) >= room || !unicode.IsPrint(r) {
			continue
		}
		if id == "domain" {
			r = unicode.ToLower(r)
			star := r == '*' && a+len(keep) == 0 && !(b < len(e.buf) && e.buf[b] == '*')
			if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-' || star) {
				continue
			}
		}
		keep = append(keep, r)
	}
	if len(keep) == 0 && !e.hasSel() {
		return
	}
	e.insert(keep)
	g.edited(id)
}

// typed is one UTF-16 unit typed into the focused box (WM_CHAR, which also brings Ctrl+A/C/X/V).
func (g *certWin) typed(c uint16) {
	id := g.focus
	e := g.box(id)
	if e == nil {
		return
	}
	secret := id == "input" && g.q != nil && g.q.Secret
	switch {
	case c == 0x01: // Ctrl+A
		e.selectAll()
		g.invalidate()
		return
	case c == 0x03: // Ctrl+C (never from a secret box, as in Windows)
		if e.hasSel() && !secret {
			SetClipboard(e.selected())
		}
		return
	}
	if !g.editable(id) {
		return
	}
	switch {
	case c == 0x18: // Ctrl+X
		if e.hasSel() && !secret {
			SetClipboard(e.selected())
			e.deleteSel()
			g.edited(id)
		}
	case c == 0x16: // Ctrl+V
		g.putText(id, strings.TrimSpace(clipboardText()))
	case c == 0x08: // Backspace
		if !e.deleteSel() {
			e.deleteRange(e.caret-1, e.caret)
		}
		g.edited(id)
	case c == 0x7F: // Ctrl+Backspace: the word before the caret
		if !e.deleteSel() {
			e.deleteRange(wordLeft(e.buf, e.caret), e.caret)
		}
		g.edited(id)
	case c < 0x20, c >= 0xD800 && c < 0xE000:
		return
	default:
		g.putText(id, string(rune(c)))
	}
}

// key is a key pressed with a box (or the question's text) focused: moving the caret and selecting, and
// Delete. It says whether it took the key.
func (g *certWin) key(vk uintptr) bool {
	id := g.focus
	e := g.box(id)
	if e == nil {
		return false
	}
	shift, ctrl := keyDown(vkShift), keyDown(vkControl)
	if id == "qtext" { // read-only: the arrows only change the selection, and only with Shift
		if !shift {
			return false
		}
	}
	switch vk {
	case vkLeft:
		switch {
		case e.hasSel() && !shift:
			a, _ := e.sel()
			e.moveTo(a, false)
		case ctrl:
			e.moveTo(wordLeft(e.buf, e.caret), shift)
		default:
			e.moveTo(e.caret-1, shift)
		}
	case vkRight:
		switch {
		case e.hasSel() && !shift:
			_, b := e.sel()
			e.moveTo(b, false)
		case ctrl:
			e.moveTo(wordRight(e.buf, e.caret), shift)
		default:
			e.moveTo(e.caret+1, shift)
		}
	case vkHome:
		e.moveTo(0, shift)
	case vkEnd:
		e.moveTo(len(e.buf), shift)
	case vkDelete:
		if !g.editable(id) {
			return false
		}
		if !e.deleteSel() {
			if ctrl {
				e.deleteRange(e.caret, wordRight(e.buf, e.caret))
			} else {
				e.deleteRange(e.caret, e.caret+1)
			}
		}
		g.edited(id)
		return true
	default:
		return false
	}
	g.caretOn = true
	g.invalidate()
	return true
}

// fitScroll scrolls a box's text so the caret stays in view, and no further than its end.
func (g *certWin) fitScroll(id string, tw func(string) int) {
	e := g.box(id)
	s := g.shown(id)
	w := g.textRect(id).right - g.textRect(id).left
	cx, total := tw(string(s[:e.caret])), tw(string(s))
	if cx-e.scroll > w {
		e.scroll = cx - w
	}
	if cx-e.scroll < 0 {
		e.scroll = cx
	}
	e.scroll = max(0, min(e.scroll, total+g.p(2)-w))
}

func closeCert() {
	g := cw
	if g == nil {
		return
	}
	g.answer(-1)
	cw = nil
	certMu.Lock()
	certState.running = false
	certHwnd = 0
	pendingQ := certState.qReply
	certState.q, certState.qReply = nil, nil
	certMu.Unlock()
	if pendingQ != nil {
		pendingQ <- answer{button: -1}
	}
	frame := g.frame
	from := 0.0
	if !g.openAt.IsZero() {
		from = easeOut(float64(time.Since(g.openAt).Microseconds()) / 1000 / openFadeMs)
	}
	closed := g.app.Closed
	fadeOut(g.hwnd, from, func() {
		frame.free()
		if closed != nil {
			go closed()
		}
	})
}

// Status colours, after WinUI's system fills: success, caution, critical.
func toneColor(tone int, dark bool, pal palette) color {
	switch {
	case tone == ToneGood && dark:
		return color{108, 203, 95, 1}
	case tone == ToneGood:
		return color{15, 123, 15, 1}
	case tone == ToneWarn && dark:
		return color{252, 225, 0, 1}
	case tone == ToneWarn:
		return color{157, 93, 0, 1}
	case tone == ToneBad:
		return dlgColorsFor(dark).critical
	}
	return pal.muted
}

func (g *certWin) render() {
	f := g.frame
	pal := paletteFor(g.dark)
	if !hasSystemBackdrop() {
		pal.base, pal.level = color{}, 0
	}
	c := dlgColorsFor(g.dark)
	if pal.level != 0 {
		f.fillLevel(pal.level, pal.base.a)
	} else {
		f.fill(pal.base)
	}
	radius := float64(dlgRadius) * float64(g.dpi) / baseDPI
	big := float64(8) * float64(g.dpi) / baseDPI
	hl := hairline(g.dpi)
	f.fillRoundRect(rect{0, g.footerTop, g.w, g.h}, 0, c.footer)
	f.fillRoundRect(rect{0, g.footerTop, g.w, g.footerTop + hl}, 0, pal.sep)
	left, right := g.p(dlgPad), g.w-g.p(dlgPad)
	tw := textWidthAt(g.dpi)

	box := func(id string, on bool) {
		b := g.ctl[id]
		fill := mix(c.fieldRest, c.fieldHover, g.hover[id])
		fill = mix(fill, c.fieldFocus, g.focused[id])
		border := c.border
		if !on {
			fill.a *= 0.5
			border.a *= 0.5
		}
		f.fillRoundRect(b, radius, fill)
		f.strokeRoundRect(b, radius, float64(hl), border)
		in := int(radius / 2)
		if on {
			f.fillRoundRect(rect{b.left + in, b.bottom - hl, b.right - in, b.bottom}, 0, c.line)
		}
		if t := g.focused[id]; t > 0 {
			acc := g.accent
			acc.a *= t
			h := lerpInt(hl, g.p(dipEditLine), t)
			f.fillRoundRect(rect{b.left + in, b.bottom - h, b.right - in, b.bottom}, 0, acc)
		}
	}
	button := func(id string, primary bool) {
		r := g.ctl[id]
		if primary {
			fill := g.accent
			fill.a = 1 - 0.1*g.hover[id] - 0.1*g.press[id]
			f.fillRoundRect(r, radius, fill)
			return
		}
		fill := mix(mix(c.btn, c.btnHover, g.hover[id]), c.btnPressed, g.press[id])
		border := c.border
		if !g.live(id) {
			fill.a *= 0.5
			border.a *= 0.5
		}
		f.fillRoundRect(r, radius, fill)
		f.strokeRoundRect(r, radius, float64(hl), border)
	}

	// A selection: the accent colour behind it, its text drawn again on top in the accent's text colour.
	type selArea struct {
		r    rect // where the highlight is
		clip rect // what it may cover
	}
	var sels []selArea
	boxSel := func(id string) {
		e := g.box(id)
		if g.focus != id || !e.hasSel() {
			return
		}
		s, tb := g.shown(id), g.textRect(id)
		a, b := e.sel()
		x0 := tb.left - e.scroll
		r := rect{x0 + tw(string(s[:a])), tb.top + g.p(6), x0 + tw(string(s[:b])), tb.bottom - g.p(6)}
		sels = append(sels, selArea{r: r, clip: tb})
	}
	if g.focus == "domain" || g.focus == "input" {
		g.fitScroll(g.focus, tw)
	}

	var caretAt rect
	if g.q == nil {
		box("domain", !g.busy)
		boxSel("domain")
		card := rect{left, g.cardY, right, g.cardY + g.p(cwCardH)}
		f.fillRoundRect(card, big, c.btn)
		f.strokeRoundRect(card, big, float64(hl), c.border)
		for _, id := range []string{"folder", "update"} { // subtle buttons: a tint on hover
			if h, pr := g.hover[id], g.press[id]; h+pr > 0 {
				f.fillRoundRect(g.ctl[id], radius, mix(mix(color{}, c.btnHover, h), c.btnPressed, pr))
			}
		}
		for _, id := range []string{"get", "install"} {
			r := g.ctl[id]
			fill := mix(mix(c.btn, c.btnHover, g.hover[id]), c.btnPressed, g.press[id])
			border := c.border
			if g.busy {
				fill.a *= 0.5
				border.a *= 0.5
			}
			f.fillRoundRect(r, big, fill)
			f.strokeRoundRect(r, big, float64(hl), border)
		}
		button("ca", false) // WinUI's ComboBox looks like a button
		button("dinfo", false)
		button("cainfo", false)
		button("token", false)
		if g.accountBtn != "" {
			button("account", false)
		}
		button("close", false)
	} else {
		for i := range g.q.Buttons {
			button(qid(i), i == 0)
		}
		if g.q.Input != "" {
			box("input", true)
			boxSel("input")
		}
		if len(g.q.Choices) > 0 {
			button("qpick", false) // like the Authority box
		}
		if g.focus == "qtext" && g.note.hasSel() {
			nr := g.noteRect()
			a, b := g.note.sel()
			for _, r := range wrapRects(g.q.Text, formatsFor(g.dpi).wrap, float64(nr.right-nr.left), float64(nr.bottom-nr.top),
				utf16Index(g.q.Text, a), utf16Index(g.q.Text, b)) {
				r = rect{r.left + nr.left, r.top + nr.top, r.right + nr.left, r.bottom + nr.top}
				sels = append(sels, selArea{r: r, clip: nr})
			}
		}
	}
	for _, s := range sels {
		r := rect{max(s.r.left, s.clip.left), s.r.top, min(s.r.right, s.clip.right), s.r.bottom}
		if r.right > r.left {
			f.fillRoundRect(r, 0, g.selBg)
		}
	}

	initText()
	fs := formatsFor(g.dpi)
	pass := beginText(f)
	ink := pal.text
	dim := func(on bool) color {
		if on {
			return pal.text
		}
		return pal.muted
	}
	// onSel draws text again in the selection's colour, inside each highlight that lies in area.
	onSel := func(area rect, drawAgain func(c color)) {
		for _, s := range sels {
			r := rect{max(s.r.left, area.left), max(s.r.top, area.top), min(s.r.right, area.right), min(s.r.bottom, area.bottom)}
			if r.right > r.left && r.bottom > r.top {
				pass.clip(r)
				drawAgain(color{255, 255, 255, 1})
				pass.unclip()
			}
		}
	}
	// boxText draws a box's text scrolled to keep the caret in view (or its grey hint when empty), and
	// says where the caret goes.
	boxText := func(id, hint string, ink color) rect {
		e, s, tb := g.box(id), g.shown(id), g.textRect(id)
		if len(s) == 0 {
			pass.draw(hint, fs.text, tb, pal.muted)
			return rect{tb.left, tb.top, 0, tb.bottom}
		}
		full := rect{tb.left - e.scroll, tb.top, tb.left - e.scroll + tw(string(s)) + g.p(8), tb.bottom}
		pass.clip(tb)
		pass.draw(string(s), fs.text, full, ink)
		pass.unclip()
		onSel(tb, func(c color) { pass.draw(string(s), fs.text, full, c) })
		return rect{tb.left - e.scroll + tw(string(s[:e.caret])), tb.top, 0, tb.bottom}
	}
	if g.q == nil {
		pass.draw(g.app.Title, fs.title, rect{left, g.titleY, right, g.titleY + g.p(dlgTitleH)}, ink)
		pass.draw(string(rune(0xE896)), fs.rowIcon, g.ctl["update"], mix(dim(!g.busy), pal.muted, g.press["update"])) // Download
		sy := g.titleY + g.p(dlgTitleH)
		pass.draw(g.app.Subtitle, fs.text, rect{left, sy, right, sy + g.p(dlgSubtitleH)}, pal.muted)

		d := g.ctl["domain"]
		pass.draw("Domain", fs.text, rect{left, d.top, d.left - g.p(8), d.bottom}, dim(!g.busy))
		if at := boxText("domain", "example.com or *.example.com", dim(!g.busy)); g.focus == "domain" {
			caretAt = at
		}
		cover := "Enter a domain whose DNS you manage."
		if dom := BaseDomain(g.domain.text()); dom != "" {
			cover = "Wildcard: covers *." + dom + " and " + dom
		}
		pass.draw(cover, fs.text, rect{d.left, g.coverY, right, g.coverY + g.p(cwLineH)}, pal.muted)

		ca := g.ctl["ca"]
		caOn := g.live("ca")
		pass.draw("Authority", fs.text, rect{left, ca.top, ca.left - g.p(8), ca.bottom}, dim(!g.busy))
		pass.draw(g.authority, fs.text, rect{ca.left + g.p(dlgTextPad), ca.top, ca.right - g.p(36), ca.bottom}, dim(caOn))
		pass.draw(string(rune(0xE70D)), fs.small, rect{ca.right - g.p(36), ca.top, ca.right - g.p(8), ca.bottom}, mix(dim(caOn), pal.muted, 0.3))
		for _, id := range []string{"dinfo", "cainfo"} { // Info, the circled i
			pass.draw(string(rune(0xE946)), fs.rowIcon, g.ctl[id], mix(dim(!g.busy), pal.muted, g.press[id]))
		}

		pad := g.p(16)
		heading := "Certificate next to this app"
		if g.app.Folder != "" { // test mode keeps its own
			heading = "Certificate in “" + g.app.Folder + "”"
		}
		textR := g.ctl["folder"].left - g.p(8)
		pass.draw(heading, fs.strong, rect{left + pad, g.cardY + g.p(8), textR, g.cardY + g.p(28)}, ink)
		pass.draw(g.status, fs.text, rect{left + pad, g.cardY + g.p(28), textR, g.cardY + g.p(48)}, toneColor(g.tone, g.dark, pal))
		pass.draw(string(rune(0xE838)), fs.rowIcon, g.ctl["folder"], mix(ink, pal.muted, g.press["folder"])) // FolderOpen

		bigText := func(id, icon, title, desc string) {
			r := g.ctl[id]
			on := !g.busy
			pass.draw(icon, fs.rowIcon, rect{r.left + g.p(12), r.top, r.left + g.p(44), r.bottom}, dim(on))
			x := r.left + g.p(52)
			pass.draw(title, fs.strong, rect{x, r.top + g.p(12), r.right - pad, r.top + g.p(32)}, dim(on))
			pass.draw(desc, fs.text, rect{x, r.top + g.p(32), r.right - pad, r.top + g.p(52)}, pal.muted)
		}
		bigText("get", string(rune(0xEB95)), "Get SSL Certificate", "Saved next to this app, in a folder per authority")
		bigText("install", string(rune(0xE7F4)), "Install for Remote Desktop", "Pick a certificate here and use it for RDP on this PC")

		lines := g.log
		if len(lines) > cwLogLines {
			lines = lines[len(lines)-cwLogLines:]
		}
		for i, l := range lines {
			ly := g.logY + g.p(cwLineH*float64(i))
			lc := pal.muted
			if i == len(lines)-1 {
				lc = pal.text
			}
			pass.draw(l, fs.text, rect{left, ly, right, ly + g.p(cwLineH)}, lc)
		}
		pass.draw("DNS provider", fs.center, g.ctl["token"], mix(dim(!g.busy), pal.muted, g.press["token"]))
		if g.accountBtn != "" {
			pass.draw(g.accountBtn, fs.center, g.ctl["account"], mix(dim(!g.busy), pal.muted, g.press["account"]))
		}
		pass.draw("Close", fs.center, g.ctl["close"], mix(dim(!g.busy), pal.muted, g.press["close"]))
	} else {
		q := g.q
		pass.draw(q.Title, fs.title, rect{left, g.titleY, right, g.titleY + g.p(dlgTitleH)}, ink)
		bottom := g.footerTop - g.p(dlgSectionGap)
		if len(q.Choices) > 0 {
			bottom = g.qInputY - g.p(cwLineH) - g.p(8)
			ly := g.qInputY - g.p(cwLineH) - g.p(4)
			pass.draw(q.Label, fs.text, rect{left, ly, right, ly + g.p(cwLineH)}, ink)
			pk := g.ctl["qpick"]
			pass.draw(q.Choices[g.pick], fs.text, rect{pk.left + g.p(dlgTextPad), pk.top, pk.right - g.p(36), pk.bottom}, ink)
			pass.draw(string(rune(0xE70D)), fs.small, rect{pk.right - g.p(36), pk.top, pk.right - g.p(8), pk.bottom}, mix(ink, pal.muted, 0.3))
		}
		if q.Input != "" {
			bottom = g.qInputY - g.p(cwLineH) - g.p(8)
			ly := g.qInputY - g.p(cwLineH) - g.p(4)
			pass.draw(q.Input, fs.text, rect{left, ly, right, ly + g.p(cwLineH)}, ink)
			if at := boxText("input", q.Hint, ink); g.focus == "input" {
				caretAt = at
			}
		}
		nr := rect{left, g.qTextY, right, bottom}
		pass.draw(q.Text, fs.wrap, nr, ink)
		if g.focus == "qtext" {
			onSel(nr, func(c color) { pass.draw(q.Text, fs.wrap, nr, c) })
		}
		for i, b := range q.Buttons {
			bi := ink
			if i == 0 {
				bi = c.onAccent
				bi.a = 1 - 0.3*g.press[qid(i)]
			} else {
				bi = mix(ink, pal.muted, g.press[qid(i)])
			}
			pass.draw(b, fs.center, g.ctl[qid(i)], bi)
		}
	}
	pass.end()
	pGdiFlush.Call()
	if g.q == nil && g.updNew { // a newer version is out: an accent dot on the update button
		u, d := g.ctl["update"], g.p(7)
		dot := rect{u.right - g.p(6) - d, u.top + g.p(6), u.right - g.p(6), u.top + g.p(6) + d}
		f.fillRoundRect(dot, float64(d)/2, g.accent)
	}
	if g.focus != "" && g.caretOn && caretAt.bottom > 0 {
		h := g.p(dipCaretH)
		y := caretAt.top + (caretAt.bottom-caretAt.top-h)/2
		f.fillRoundRect(rect{caretAt.left, y, caretAt.left + hl, y + h}, 0, pal.text)
	}
}

func (g *certWin) clientPoint(screenX, screenY int) (int, int) {
	var r rect32
	pGetWindowRect.Call(g.hwnd, uintptr(unsafe.Pointer(&r)))
	return screenX - int(r.left), screenY - int(r.top)
}

func (g *certWin) setHot(id string) {
	if id != g.hot {
		g.hot = id
		g.animate()
	}
}

func certProc(hwnd, message, wParam, lParam uintptr) uintptr {
	g := cw
	if g != nil && g.hwnd != hwnd {
		g = nil
	}
	switch message {
	case wmNCCalcSize:
		if wParam != 0 {
			return 0
		}
	case wmNCHitTest:
		if g != nil {
			if x, y := g.clientPoint(int(int16(lParam)), int(int16(lParam>>16))); g.at(x, y) == "" {
				return htCaption
			}
		}
		return htClient
	case wmNCPaint:
		return 0
	case wmNCActivate:
		r, _, _ := pDefWindowProc.Call(hwnd, message, wParam, ^uintptr(0))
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
			if id := g.at(g.clientPoint(int(pt.x), int(pt.y))); (g.box(id) != nil || g.dragging != "") && (g.live(id) || g.dragging != "") {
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
			x, y := int(int16(lParam)), int(int16(lParam>>16))
			if g.dragging != "" { // selecting: the caret follows the pointer, even outside the box
				if e := g.box(g.dragging); e != nil {
					if i := g.indexAt(g.dragging, x, y); i != e.caret {
						e.moveTo(i, true)
						g.caretOn = true
						g.invalidate()
					}
				}
				return 0
			}
			g.setHot(g.at(x, y))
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
			x, y := int(int16(lParam)), int(int16(lParam>>16))
			id := g.at(x, y)
			g.pressed = id
			if g.box(id) != nil {
				g.pointerDown(id, x, y)
			} else if id == "" {
				g.setFocus("")
			}
			g.animate()
		}
		return 0
	case wmLButtonUp:
		if g != nil {
			if g.dragging != "" {
				g.dragging = ""
				pReleaseCapture.Call()
			}
			id := g.at(int(int16(lParam)), int(int16(lParam>>16)))
			pressed := g.pressed
			g.pressed = ""
			g.animate()
			if id != "" && id == pressed && g.box(id) == nil {
				g.click(id)
			}
		}
		return 0
	case wmRButtonDown:
		if g != nil {
			x, y := int(int16(lParam)), int(int16(lParam>>16))
			if id := g.at(x, y); g.box(id) != nil {
				g.rightDown(id, x, y)
			}
		}
		return 0
	case wmContextMenu: // after a right click (DefWindowProc sends it), or Shift+F10 / the menu key
		if g != nil && g.box(g.focus) != nil {
			x, y := int(int16(lParam)), int(int16(lParam>>16))
			if lParam == ^uintptr(0) || int32(lParam) == -1 { // from the keyboard: at the caret's box
				var wr rect32
				pGetWindowRect.Call(g.hwnd, uintptr(unsafe.Pointer(&wr)))
				r := g.ctl[g.focus]
				x, y = int(wr.left)+r.left+g.p(dlgTextPad), int(wr.top)+r.bottom
			} else if id := g.at(g.clientPoint(x, y)); id != g.focus {
				break // not over the focused box: nothing to offer
			}
			g.contextMenu(rect{x, y, x, y})
			return 0
		}
	case wmKeyDown:
		if g != nil {
			if (g.q != nil || !g.busy) && g.key(wParam) {
				return 0
			}
			switch wParam {
			case vkReturn:
				if g.q != nil {
					g.answer(0)
				}
			case vkEscape:
				if g.q != nil {
					g.answer(len(g.q.Buttons) - 1)
				}
			}
		}
		return 0
	case wmChar:
		if g != nil && (g.q != nil || !g.busy) {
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
			s := (*rect32)(unsafe.Add(unsafe.Pointer(nil), lParam))
			g.frame.free()
			g.frame = newDIB(g.w, g.h)
			pSetWindowPos.Call(hwnd, 0, uintptr(s.left), uintptr(s.top), uintptr(g.w), uintptr(g.h), swpNoZOrder|swpNoActivate)
			g.invalidate()
		}
		return 0
	case wmClose:
		if g != nil && (!g.busy || g.q != nil) {
			closeCert()
		}
		return 0
	}
	r, _, _ := pDefWindowProc.Call(hwnd, message, wParam, lParam)
	return r
}
