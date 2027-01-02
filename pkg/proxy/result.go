package proxy

import (
	"encoding/base64"
	"encoding/json"
	"unicode/utf8"
)

// EncodeResult is json.Marshal for a result, or a part of one, that must fit in
// MaxResultBytes. A binary value takes up to six times its size as JSON, so the size
// is worked out first, and a result over the limit is refused before it is built.
func EncodeResult(v any) ([]byte, error) {
	if encodedSize(v) > MaxResultBytes {
		return nil, ErrResultTooLarge
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxResultBytes {
		return nil, ErrResultTooLarge
	}
	return b, nil
}

// encodedSize is at most the size of v as JSON. It counts the text and binary values
// that a database or Redis returns, and not punctuation or other types, which cannot
// grow much. It stops soon after MaxResultBytes.
func encodedSize(v any) int {
	size := 0
	switch t := v.(type) {
	case string:
		return encodedStringSize(t)
	case []byte:
		return base64.StdEncoding.EncodedLen(len(t))
	case []any:
		for _, e := range t {
			if size += encodedSize(e); size > MaxResultBytes {
				break
			}
		}
	case []string:
		for _, e := range t {
			if size += encodedStringSize(e); size > MaxResultBytes {
				break
			}
		}
	case map[string]any:
		for k, e := range t {
			if size += encodedStringSize(k) + encodedSize(e); size > MaxResultBytes {
				break
			}
		}
	case []map[string]any:
		for _, e := range t {
			if size += encodedSize(e); size > MaxResultBytes {
				break
			}
		}
	}
	return size
}

// encodedStringSize is the size of s as encoding/json writes it, without the quotes.
// A byte that is not valid UTF-8 counts as 3, as Go 1.27 writes it. Before, it took 6.
func encodedStringSize(s string) int {
	size := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"', c == '\\', c == '\b', c == '\f', c == '\n', c == '\r', c == '\t':
				size += 2
			case c < ' ', c == '<', c == '>', c == '&':
				size += 6 // \u0000
			default:
				size++
			}
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		switch r {
		case utf8.RuneError:
			size += 3
		case '\u2028', '\u2029':
			size += 6
		default:
			size += n
		}
		i += n
	}
	return size
}
