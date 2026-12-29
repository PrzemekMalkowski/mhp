package cols

import (
	"bytes"
	"testing"
)

func TestJSON(t *testing.T) {
	for _, s := range []string{
		``, `null`, `7`, `[]`, `{}`, `[1,2,3,-4]`,
		`[{"t":1000,"m":{"a":1,"b \"x\":":2},"l":[1,[2,3],{"c":4}]},{"t":2000,"m":{"b \"x\":":5},"l":[]}]`,
		`{"f":1.5,"e":1e21,"z":-0,"big":18446744073709551615,"min":-9223372036854775808,"max":9223372036854775807}`,
		`[1.5,2,2.5,3]`,                            // fractions and integers in one place
		`[{"a":0.5,"b":1},{"a":2,"b":3}]`,          // a place whose first number is a fraction
		`{"s":"# 12 {[ \\","u":"\u003c é","x":12}`, // text that looks like structure or a placeholder
		`{ "a" : [ 1 , 2 ] }`,
	} {
		j, err := SplitJSON([]byte(s))
		if err != nil {
			t.Errorf("%s: %v", s, err)
			continue
		}
		got, err := j.Join()
		if err != nil || !bytes.Equal(got, []byte(s)) {
			t.Errorf("%s: joined to %s (%v), text %s", s, got, err, j.Text)
		}
	}
	// what it is for: like objects leave a repeating text
	j, _ := SplitJSON([]byte(`[{"t":1000,"v":5},{"t":2000,"v":5}]`))
	if string(j.Text) != `[{"t":#,"v":#},{"t":#,"v":#}]` || len(j.Ints) != 2 {
		t.Errorf("split: %s, %d columns", j.Text, len(j.Ints))
	}
}

func TestJSONDamaged(t *testing.T) {
	for _, j := range []JSON{{Text: []byte(`[#]`)}, {Text: []byte(`[#,#]`), Ints: [][]byte{{2}}}, {Text: []byte(`]`)}, {Text: []byte(`"ab`)}, {Text: []byte(`"\`)}} {
		if b, err := j.Join(); err == nil {
			t.Errorf("%s: joined to %s, want an error", j.Text, b)
		}
	}
}
