package winmenu

import "testing"

func TestTextFieldEditing(t *testing.T) {
	var e textField
	e.set("example.com")
	if e.caret != 11 || e.hasSel() {
		t.Fatalf("set: caret %d sel %v", e.caret, e.hasSel())
	}
	e.moveTo(7, false) // after "example"
	e.insert([]rune("-test"))
	if got := e.text(); got != "example-test.com" {
		t.Fatalf("insert midway: %q", got)
	}
	e.moveTo(0, false)
	e.moveTo(7, true) // select "example"
	if got := e.selected(); got != "example" {
		t.Fatalf("selected %q", got)
	}
	e.insert([]rune("my"))
	if got := e.text(); got != "my-test.com" || e.caret != 2 {
		t.Fatalf("replace selection: %q caret %d", got, e.caret)
	}
	e.deleteRange(wordLeft(e.buf, e.caret), e.caret) // Ctrl+Backspace
	if got := e.text(); got != "-test.com" {
		t.Fatalf("ctrl+backspace: %q", got)
	}
	e.selectAll()
	if !e.deleteSel() || e.text() != "" || e.caret != 0 {
		t.Fatalf("delete all: %q", e.text())
	}
}

func TestWords(t *testing.T) {
	b := []rune("sub.example.com")
	if i := wordRight(b, 0); i != 4 {
		t.Errorf("wordRight from 0 = %d, want 4", i)
	}
	if i := wordLeft(b, 11); i != 4 {
		t.Errorf("wordLeft from 11 = %d, want 4", i)
	}
	if a, z := wordAt(b, 6); a != 4 || z != 11 {
		t.Errorf("wordAt(6) = %d..%d, want 4..11", a, z)
	}
	note := []rune("3. Run:\n      gcloud publicca create\n4. Done")
	a, z := lineAt(note, 20)
	if got := string(note[a:z]); got != "gcloud publicca create" {
		t.Errorf("lineAt = %q", got)
	}
}

func TestUTF16Index(t *testing.T) {
	s := "a“b”😀c"
	for i := 0; i <= 6; i++ {
		if got := runeIndex(s, utf16Index(s, i)); got != i {
			t.Errorf("round trip %d → %d", i, got)
		}
	}
	if got := utf16Index(s, 6); got != 7 { // the emoji is two UTF-16 units
		t.Errorf("utf16Index(6) = %d, want 7", got)
	}
}
