// Package cols stores data by column for the offline copies, so that a general compressor (zstd) sees like values
// next to each other: varint columns, and JSON with its integers split out.
package cols

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
)

var errShort = errors.New("cols: column ends early")

// Column reads a varint column. The first error sticks and later reads return 0: check Err once at the end.
type Column struct {
	B   []byte
	Err error
	i   int
}

// More reports whether there are values left.
func (c *Column) More() bool { return c.i < len(c.B) }

// Uint is small enough to be inlined: most values take one byte, and an offline copy reads tens of millions.
func (c *Column) Uint() uint64 {
	if c.i < len(c.B) && c.B[c.i] < 0x80 {
		c.i++
		return uint64(c.B[c.i-1])
	}
	return c.long()
}

func (c *Column) long() uint64 {
	v, n := binary.Uvarint(c.B[c.i:])
	if n <= 0 {
		c.i, c.Err = len(c.B), errShort
		return 0
	}
	c.i += n
	return v
}

func (c *Column) Int() int64 {
	u := c.Uint()
	return int64(u>>1) ^ -int64(u&1)
}

// JSON is a JSON text with its integers taken out: Text has a '#' for each, and Ints has one column per place in the
// document (the path of object keys; all elements of an array share theirs), in order of first appearance, holding
// the difference from the previous integer at that place. A list of like objects turns into a text that repeats
// itself exactly and columns of small numbers.
type JSON struct {
	Text []byte
	Ints [][]byte
}

// SplitJSON splits a valid JSON text; Join gives back the same bytes.
func SplitJSON(in []byte) (JSON, error) {
	var out JSON
	var last []int64
	text, err := walk(in, func(text []byte, tok []byte, col int) ([]byte, error) {
		s := string(tok)
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil || strconv.FormatInt(v, 10) != s { // a fraction, an exponent, beyond int64: stays in the text
			return append(text, tok...), nil
		}
		for col >= len(out.Ints) {
			out.Ints, last = append(out.Ints, nil), append(last, 0)
		}
		out.Ints[col] = binary.AppendVarint(out.Ints[col], v-last[col])
		last[col] = v
		return append(text, '#'), nil
	})
	out.Text = text
	return out, err
}

// Join is the inverse of SplitJSON.
func (j JSON) Join() ([]byte, error) {
	c := make([]Column, len(j.Ints))
	for i := range c {
		c[i].B = j.Ints[i]
	}
	last := make([]int64, len(c))
	return walk(j.Text, func(text []byte, tok []byte, col int) ([]byte, error) {
		if tok[0] != '#' {
			return append(text, tok...), nil
		}
		if col >= len(c) {
			return nil, errShort
		}
		last[col] += c[col].Int()
		return strconv.AppendInt(text, last[col], 10), c[col].Err
	})
}

// place is a path in the document.
type place struct {
	key  string // with its quotes
	keys []*place
	elem *place
	col  int // number of the column, -1 before the first number here
}

// walk copies a JSON text, calling num for every number (or '#') with the column of its place. Columns are numbered
// as their first number comes up, fractions included, so splitting and joining number them alike.
func walk(in []byte, num func(text, tok []byte, col int) ([]byte, error)) ([]byte, error) {
	type level struct {
		at   *place
		arr  bool
		next int // where in at.keys the next key is expected: like objects have their keys in the same order
	}
	out := make([]byte, 0, len(in)+len(in)/4)
	stack := []level{{at: &place{col: -1}, arr: true}}
	var key []byte
	cols := 0
	here := func() *place {
		l := &stack[len(stack)-1]
		if l.arr {
			if l.at.elem == nil {
				l.at.elem = &place{col: -1}
			}
			return l.at.elem
		}
		n := len(l.at.keys)
		for k := 0; k < n; k++ {
			i := l.next + k
			if i >= n {
				i -= n
			}
			if p := l.at.keys[i]; p.key == string(key) {
				l.next = i + 1
				return p
			}
		}
		p := &place{key: string(key), col: -1}
		l.at.keys = append(l.at.keys, p)
		l.next = n + 1
		return p
	}
	from := 0 // in[from:i] is still to be copied
	for i := 0; i < len(in); {
		j := i + 1
		switch c := in[i]; {
		case c == '"':
			for j < len(in) && in[j] != '"' {
				if in[j] == '\\' {
					j++
				}
				j++
			}
			if j++; j > len(in) {
				return nil, fmt.Errorf("cols: unterminated string at %d", i)
			}
			if j < len(in) && in[j] == ':' {
				key = in[i:j]
			}
		case c == '{' || c == '[':
			stack = append(stack, level{at: here(), arr: c == '['})
		case c == '}' || c == ']':
			if len(stack) == 1 {
				return nil, fmt.Errorf("cols: unbalanced %q at %d", c, i)
			}
			stack = stack[:len(stack)-1]
		case c == '#' || c == '-' || c >= '0' && c <= '9':
			for c != '#' && j < len(in) && numByte(in[j]) {
				j++
			}
			p := here()
			if p.col < 0 {
				p.col = cols
				cols++
			}
			var err error
			if out, err = num(append(out, in[from:i]...), in[i:j], p.col); err != nil {
				return nil, err
			}
			from = j
		}
		i = j
	}
	return append(out, in[from:]...), nil
}

func numByte(c byte) bool {
	return c >= '0' && c <= '9' || c == '.' || c == '-' || c == '+' || c == 'e' || c == 'E'
}
