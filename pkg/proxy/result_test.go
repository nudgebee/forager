package proxy

import (
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"
)

// The size must not be larger than the one encoding/json produces, which would refuse
// a result that fits. Only for invalid UTF-8 may it be smaller, as that depends on
// the Go version.
func TestEncodedStringSize(t *testing.T) {
	var ascii, invalid strings.Builder
	for c := range 128 {
		ascii.WriteByte(byte(c))
		invalid.WriteByte(byte(128 + c))
		invalid.WriteByte('.')
	}
	for s, exact := range map[string]bool{
		"": true, "plain": true, ascii.String(): true, "é€😀": true, "\u2028\u2029\ufffd": true,
		invalid.String(): false, "\xe2\x82": false, "\xf0\x9f\x98": false,
	} {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		got, want := encodedStringSize(s), len(b)-2
		if got > want || exact && got != want || got < want/2 {
			t.Errorf("%q: size %d, encoding/json writes %d", s, got, want)
		}
	}
}

func TestEncodeResult(t *testing.T) {
	half := strings.Repeat("a", MaxResultBytes/2)
	binary := strings.Repeat("\x00", MaxResultBytes/6+1)
	for name, tc := range map[string]struct {
		v        any
		tooLarge bool
	}{
		"text that fits":             {[]any{half, 1, nil, true}, false},
		"text over the limit":        {[]any{half, half}, true},
		"binary text":                {binary, true},
		"half as much":               {binary[:len(binary)/2], false},
		"bytes":                      {[]any{make([]byte, MaxResultBytes/4*3+3)}, true},
		"in a map":                   {map[string]any{"result": map[string]any{"field": binary}}, true},
		"a map's key":                {map[string]any{binary: 1}, true},
		"in a list of strings":       {[]map[string]any{{"args": []string{"GET", binary}}}, true},
		"over only with its quotes":  {half + half, true},
		"a type that is not counted": {[][]string{{half, half}}, true},
	} {
		b, err := EncodeResult(tc.v)
		if errors.Is(err, ErrResultTooLarge) != tc.tooLarge || (err != nil) != tc.tooLarge {
			t.Errorf("%s: too large = %v, got %v", name, tc.tooLarge, err)
		}
		if err == nil {
			if want, _ := json.Marshal(tc.v); string(b) != string(want) {
				t.Errorf("%s: not what json.Marshal returns", name)
			}
		}
	}
	if _, err := EncodeResult(func() {}); err == nil || errors.Is(err, ErrResultTooLarge) {
		t.Errorf("a value JSON cannot hold: got %v", err)
	}
}

// A result over the limit is refused without building its JSON.
func TestEncodeResult_RefusedBeforeItIsBuilt(t *testing.T) {
	v := strings.Repeat("\x00", MaxResultBytes)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := EncodeResult(v)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrResultTooLarge) {
		t.Fatalf("want ErrResultTooLarge, got %v", err)
	}
	if used := after.TotalAlloc - before.TotalAlloc; used > 1<<20 {
		t.Errorf("used %d bytes to refuse it", used)
	}
}
