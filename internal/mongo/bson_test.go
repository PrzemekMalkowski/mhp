package mongo

import "testing"

// TestUnmarshalDamaged: whatever answers on the server's port, a bad reply is an error, not a panic.
func TestUnmarshalDamaged(t *testing.T) {
	doc := func(typ byte, val ...byte) []byte {
		b := append([]byte{0, 0, 0, 0, typ, 'a', 0}, val...)
		b = append(b, 0)
		b[0] = byte(len(b))
		return b
	}
	if m, err := unmarshal(doc(0x02, 2, 0, 0, 0, 'x', 0)); err != nil || m["a"] != "x" {
		t.Fatalf("good document: %v %v", m, err)
	}
	for name, b := range map[string][]byte{
		"empty": nil, "string of length 0": doc(0x02, 0, 0, 0, 0), "string too long": doc(0x02, 255, 255, 255, 255, 'x', 0),
		"document of length 0": doc(0x03, 0, 0, 0, 0), "array of length 1": doc(0x04, 1, 0, 0, 0),
		"binary too long": doc(0x05, 255, 255, 255, 127, 0), "truncated double": doc(0x01, 1, 2),
	} {
		if m, err := unmarshal(b); err == nil {
			t.Errorf("%s: %v, want an error", name, m)
		}
	}
	for typ := 0; typ < 256; typ++ { // no type may panic on short data
		for n := 0; n < 20; n++ {
			unmarshal(doc(byte(typ), make([]byte, n)...))
		}
	}
}
