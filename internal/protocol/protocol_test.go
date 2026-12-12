package protocol

import "testing"

func TestPeekRejectsOtherVersionsAndJunk(t *testing.T) {
	if _, err := Peek([]byte(`{"v":1,"type":"welcome"}`)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"v":2,"type":"welcome"}`, `{"v":1}`, `not json`} {
		if _, err := Peek([]byte(raw)); err == nil {
			t.Errorf("%s: expected an error", raw)
		}
	}
}

func TestValidators(t *testing.T) {
	if !ValidAlias("cp1") || ValidAlias("../etc") || ValidAlias("") {
		t.Fatal("alias validation")
	}
	if !ValidStreamID("stream-0001") || ValidStreamID("short") || ValidStreamID("a/b/c/d/e/f") {
		t.Fatal("stream id validation")
	}
}
