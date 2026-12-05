// Package winmenu is the Windows tray menu: a popup drawn like the Windows 11 desktop context menu,
// with an acrylic backdrop, instead of the classic menu that TrackPopupMenu draws. Its items have the
// same methods as fyne.io/systray's, so the tray code is the same on every OS.
package winmenu

import (
	"image"
	"strings"
	"sync"
	"sync/atomic"
)

var (
	mu   sync.Mutex // guards root and every Item's fields
	root []*Item

	// The edit row being typed into, and its text. Only the menu thread touches them.
	editItem *Item
	editBuf  []rune

	// onChanged tells the menu thread that an open menu must be redrawn. Start sets it, possibly while
	// other goroutines are already changing items, so it is read and written atomically.
	onChanged atomic.Pointer[func()]
)

// changed asks for an open menu to be redrawn, if the menu thread is running.
func changed() {
	if f := onChanged.Load(); f != nil {
		(*f)()
	}
}

// Item is one row of the menu. Its methods can be called from any goroutine.
type Item struct {
	// ClickedCh receives when the row is clicked. A click is dropped if one is already waiting.
	ClickedCh chan struct{}

	// EditedCh receives the text typed into an edit row (AddSubMenuEdit) when Enter is pressed. Only the
	// newest text is kept if the previous one has not been read yet.
	EditedCh chan string

	// ExpandedCh receives whether the row's details are open each time its details button is clicked.
	// Only the newest is kept if the previous one has not been read yet.
	ExpandedCh chan bool

	title                          string
	sep, checked, disabled, hidden bool
	checkable                      bool
	kind                           string // an adapter row's type, as nics.Kind says: "wifi", "ethernet", "phone", "network"
	kids                           []*Item

	editable               bool   // clicking the row turns it into a text box
	editValue, placeholder string // what the box starts with, and what it shows when empty
	iconName               string // for an adapter row: the name its icon is picked from
	logo                   *logo  // for an adapter row: its provider's logo, drawn in place of the icon
	logoMissing            bool   // its provider has no logo: a globe instead
	faded                  bool   // drawn see-through (a turned-off adapter) but still usable
	action                 func() // a context menu's row: run on the menu thread when clicked

	// An adapter row can open, by the small button after its name, onto lines of detail below it.
	head     string   // the start of the title the button follows: the provider's name
	details  []string // the lines it opens onto, each "label\tvalue"
	expanded bool     // open; kept between menus, changed only on the menu thread
}

// SetDetails gives a row the small button after head, its name at the start of its title, which opens
// the lines below the row. An empty head or no lines takes the button away.
func (it *Item) SetDetails(head string, lines []string) {
	lines = append([]string(nil), lines...)
	it.set(func() { it.head, it.details = head, lines })
}

// SetExpanded opens or closes the row's details without animating, as when the menu starts with the
// state the user left them in.
func (it *Item) SetExpanded(open bool) { it.set(func() { it.expanded = open }) }

// Expanded reports whether the row's details are open.
func (it *Item) Expanded() bool {
	mu.Lock()
	defer mu.Unlock()
	return it.expanded
}

func newItem(title string, checked bool) *Item {
	return &Item{ClickedCh: make(chan struct{}, 1), ExpandedCh: make(chan bool, 1), title: title, checked: checked}
}

func (it *Item) expandedTo(open bool) {
	for {
		select {
		case it.ExpandedCh <- open:
			return
		default:
			select { // drop an unread older state, so the newest one wins
			case <-it.ExpandedCh:
			default:
			}
		}
	}
}

func addRoot(it *Item) *Item {
	mu.Lock()
	root = append(root, it)
	mu.Unlock()
	changed()
	return it
}

// AddMenuItem adds a row. The menu has no per-row tooltips, like the native Windows menu it replaces.
func AddMenuItem(title, _ string) *Item { return addRoot(newItem(title, false)) }

// AddMenuItemCheckbox adds a row that can show a check mark.
func AddMenuItemCheckbox(title, _ string, checked bool) *Item {
	it := newItem(title, checked)
	it.checkable = true
	return addRoot(it)
}

// AddSeparator adds a dividing line.
func AddSeparator() { addRoot(&Item{sep: true}) }

// AddSubMenuItemCheckbox adds a row to this row's submenu.
func (it *Item) AddSubMenuItemCheckbox(title, _ string, checked bool) *Item {
	kid := newItem(title, checked)
	kid.checkable = true
	mu.Lock()
	it.kids = append(it.kids, kid)
	mu.Unlock()
	changed()
	return kid
}

// AddSubMenuItem adds a plain row (no check mark) to this row's submenu.
func (it *Item) AddSubMenuItem(title, _ string) *Item {
	kid := newItem(title, false)
	mu.Lock()
	it.kids = append(it.kids, kid)
	mu.Unlock()
	changed()
	return kid
}

// SetFaded draws the row see-through, as a turned-off adapter, while it stays clickable.
func (it *Item) SetFaded(faded bool) { it.set(func() { it.faded = faded }) }

// AddSubSeparator adds a dividing line to this row's submenu.
func (it *Item) AddSubSeparator() {
	mu.Lock()
	it.kids = append(it.kids, &Item{sep: true})
	mu.Unlock()
	changed()
}

// AddSubMenuEdit adds a row to this row's submenu that becomes a text box when clicked. Enter sends
// the text on EditedCh and closes the menu; Esc goes back to the plain row.
func (it *Item) AddSubMenuEdit(title string) *Item {
	kid := newItem(title, false)
	kid.editable = true
	kid.EditedCh = make(chan string, 1)
	mu.Lock()
	it.kids = append(it.kids, kid)
	mu.Unlock()
	changed()
	return kid
}

// SetEditText sets what an edit row's text box starts with, and the grey hint it shows when empty.
func (it *Item) SetEditText(value, placeholder string) {
	it.set(func() { it.editValue, it.placeholder = value, placeholder })
}

// SetIconName picks an adapter row's icon from this name instead of from its title, so a row the user
// has renamed keeps its Ethernet or Wi-Fi icon.
func (it *Item) SetIconName(name string) { it.set(func() { it.iconName = name }) }

// SetLogo shows an image in place of the row's icon, such as an internet provider's logo. nil goes
// back to the icon, or, with missing, to a globe for a provider that has no logo.
func (it *Item) SetLogo(img image.Image, missing bool) {
	var lg *logo
	if img != nil {
		lg = newLogo(img)
	}
	it.set(func() { it.logo, it.logoMissing = lg, missing && img == nil })
}

func (it *Item) edited(s string) {
	for {
		select {
		case it.EditedCh <- s:
			return
		default:
			select { // drop an unread older text, so the newest one wins
			case <-it.EditedCh:
			default:
			}
		}
	}
}

func (it *Item) set(f func()) {
	mu.Lock()
	f()
	mu.Unlock()
	changed()
}

func (it *Item) SetTitle(title string) { it.set(func() { it.title = title }) }
func (it *Item) SetTooltip(string)     {}
func (it *Item) Disable()              { it.set(func() { it.disabled = true }) }
func (it *Item) Enable()               { it.set(func() { it.disabled = false }) }
func (it *Item) Hide()                 { it.set(func() { it.hidden = true }) }
func (it *Item) Show()                 { it.set(func() { it.hidden = false }) }
func (it *Item) Check()                { it.set(func() { it.checked = true }) }
func (it *Item) Uncheck()              { it.set(func() { it.checked = false }) }

// SetAdapterKind says what kind of adapter an adapter row is ("wifi", "ethernet", "phone", or anything
// else for "not known"), so it gets that kind's icon instead of one guessed from its name.
func (it *Item) SetAdapterKind(kind string) { it.set(func() { it.kind = kind }) }

// Checked reports whether the row shows a check mark.
func (it *Item) Checked() bool {
	mu.Lock()
	defer mu.Unlock()
	return it.checked
}

func (it *Item) click() {
	if it.action != nil {
		it.action()
		return
	}
	select {
	case it.ClickedCh <- struct{}{}:
	default:
	}
}

// snapshot is what a menu shows right now. Hidden rows are left out, and so are separators that
// would then have nothing to divide.
func snapshot(items []*Item) []row {
	mu.Lock()
	defer mu.Unlock()
	var rows []row
	for _, it := range items {
		switch {
		case it.hidden:
		case it.sep:
			if len(rows) > 0 && !rows[len(rows)-1].sep {
				rows = append(rows, row{sep: true})
			}
		default:
			hasSub := len(it.kids) > 0
			r := row{item: it, title: it.title, icon: iconForItem(it.title, hasSub, it.kind), checked: it.checked,
				checkable: it.checkable, disabled: it.disabled, hasSub: hasSub, faded: it.faded}
			if it.head != "" && len(it.details) > 0 && strings.HasPrefix(it.title, it.head) {
				r.head, r.details, r.expanded = it.head, it.details, it.expanded
			}
			if hasSub && it.iconName != "" {
				r.icon = iconForItem(it.iconName, true, it.kind) // the Windows name, as the title is the ISP's
			}
			if it.logo != nil {
				r.logo = it.logo
			} else if it.logoMissing {
				r.icon = iconGlobe
			}
			if it.editable {
				r.icon = iconRename
				if it == editItem {
					r.editing, r.title, r.placeholder = true, string(editBuf), it.placeholder
				}
			}
			rows = append(rows, r)
		}
	}
	if n := len(rows); n > 0 && rows[n-1].sep {
		rows = rows[:n-1]
	}
	return rows
}
