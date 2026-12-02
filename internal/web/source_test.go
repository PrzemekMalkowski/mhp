package web

import "testing"

func TestLabel(t *testing.T) {
	for want, r := range map[string]*SourceRepos{
		"PS for MySQL 8.4.11-11": {Flavor: "percona", Version: "8.4.11", Release: "11"},
		"MySQL 9.7.4":            {Flavor: "mysql", Version: "9.7.4"},
		"MariaDB 11.8.10":        {Flavor: "mariadb", Version: "11.8.10"},
		"":                       nil,
	} {
		if got := r.Label(); got != want {
			t.Errorf("%+v: %q, want %q", r, got, want)
		}
	}
}
