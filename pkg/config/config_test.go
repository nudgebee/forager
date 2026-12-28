package config

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad_ReadOnly(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name, line string
		want       *bool
		wantErr    bool
		wantWarn   bool
	}{
		{"true", "read_only: true", &yes, false, false},
		{"false", "read_only: false", &no, false, false},
		{"no line", "port: 5432", nil, false, false},
		{"no value", "read_only:", nil, true, false},
		{"null", "read_only: null", nil, true, false},
		{"empty text", "read_only: ''", nil, true, false},
		{"quoted", `read_only: "true"`, nil, true, false},
		{"yes", "read_only: yes", nil, true, false},
		{"number", "read_only: 1", nil, true, false},
		{"other case", "Read_Only: true", &yes, false, false},
		{"no underscore", "readonly: true", nil, false, true},
		{"dash", "read-only: true", nil, false, true},
		{"camel case", "readOnly: true", nil, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log strings.Builder
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
			defer slog.SetDefault(old)

			path := filepath.Join(t.TempDir(), "forager.yaml")
			// One datasource written without the dash loads too.
			bare := "access_key: k\naccess_secret: s\ndatasources:\n  name: orders-db\n  type: postgresql\n  " + tc.line + "\n"
			if err := os.WriteFile(path, []byte(bare), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); (err != nil) != tc.wantErr {
				t.Errorf("without the dash: err = %v, want an error: %v", err, tc.wantErr)
			}
			if warned := strings.Contains(log.String(), "orders-db"); warned != tc.wantWarn {
				t.Errorf("without the dash: warned = %v, want %v", warned, tc.wantWarn)
			}
			log.Reset()

			yaml := "access_key: k\naccess_secret: s\ndatasources:\n  - name: first\n    type: mysql\n  - name: orders-db\n    type: postgresql\n    " + tc.line + "\n"
			if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "read_only must be true or false") || !strings.Contains(err.Error(), "orders-db") {
					t.Fatalf("err = %v, want one that names orders-db", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := cfg.Datasources[1].ReadOnly
			if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
				t.Errorf("read_only = %v, want %v", got, tc.want)
			}
			if warned := strings.Contains(log.String(), "orders-db"); warned != tc.wantWarn {
				t.Errorf("warned = %v, want %v; log: %s", warned, tc.wantWarn, log.String())
			}
		})
	}
}
