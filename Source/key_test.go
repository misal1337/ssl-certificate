package main

import "testing"

func TestParseGoogleKey(t *testing.T) {
	for in, want := range map[string][2]string{
		"abc123":                            {"abc123", ""},
		"  abc123  ":                        {"abc123", ""},
		"keyId: abc123]":                    {"abc123", ""},
		"[b64MacKey: MAC_-x keyId: abc123]": {"abc123", "MAC_-x"},
		"Created an external account key\n[b64MacKey: MAC_-x\nkeyId: abc123]": {"abc123", "MAC_-x"},
		`{"keyId": "abc123", "b64MacKey": "MAC"}`:                             {"abc123", "MAC"},
		"keyId:abc123 b64MacKey:MAC":                                          {"abc123", "MAC"},
	} {
		k, m := parseGoogleKey(in)
		if k != want[0] || m != want[1] {
			t.Errorf("parseGoogleKey(%q) = %q, %q; want %q, %q", in, k, m, want[0], want[1])
		}
	}
	if keyIDChars("abc]") || !keyIDChars("a-b_C9") {
		t.Error("keyIDChars")
	}
}
