package mongostat

import "testing"

func TestParseURI(t *testing.T) {
	for _, c := range []struct{ uri, addr, db, user, pass string }{
		{"", "", "", "", ""},
		{"/tmp/mongodb-27017.sock", "/tmp/mongodb-27017.sock", "", "", ""},
		{"127.0.0.1:27018", "127.0.0.1:27018", "", "", ""},
		{"mongodb://localhost", "localhost:27017", "admin", "", ""},
		{"mongodb://mhp:s%40cret@127.0.0.1:27100/?authSource=other", "127.0.0.1:27100", "other", "mhp", "s@cret"},
		{"mongodb://mhp@127.0.0.1:27100/admin", "127.0.0.1:27100", "admin", "mhp", ""},
		{"mongodb://%2Ftmp%2Fmongodb-27017.sock", "/tmp/mongodb-27017.sock", "admin", "", ""},
	} {
		s := &Source{URI: c.uri}
		if err := s.parseURI(); err != nil {
			t.Errorf("%s: %v", c.uri, err)
			continue
		}
		if s.addr != c.addr || s.authDB != c.db || s.user != c.user || s.pass != c.pass {
			t.Errorf("%s: %q %q %q %q", c.uri, s.addr, s.authDB, s.user, s.pass)
		}
	}
	if err := (&Source{URI: "mongodb+srv://x"}).parseURI(); err == nil {
		t.Error("mongodb+srv accepted")
	}
}
