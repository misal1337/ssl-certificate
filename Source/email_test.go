package main

import "testing"

func TestIsEmail(t *testing.T) {
	for s, want := range map[string]bool{"you@example.com": true, "a.b@sub.example.co.uk": true, "you@example": false, "example.com": false, "@example.com": false, "a b@example.com": false, "a@b.com, c@d.com": false} {
		if got := isEmail(s); got != want {
			t.Errorf("isEmail(%q) = %v, want %v", s, got, want)
		}
	}
}
