package config

import (
	"strings"
	"testing"
	"time"
)

func TestValidate(t *testing.T) {
	t.Parallel()

	valid := Config{
		ListenAddress:           "0.0.0.0:8080",
		DatabaseURL:             "postgres://latchway:secret@localhost/latchway",
		Role:                    RoleAll,
		LogLevel:                "info",
		MigrateOnStart:          true,
		ShutdownTimeout:         30 * time.Second,
		ReadTimeout:             15 * time.Second,
		IdleTimeout:             90 * time.Second,
		DBMaxConnections:        20,
		DBCompletionConnections: 5,
		PublicOrigin:            "https://gateway.example.test",
		AdminSessionLifetime:    12 * time.Hour,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	invalid := valid
	invalid.DatabaseURL = ""
	invalid.Role = Role("mixed")
	invalid.DBMaxConnections = 1
	if err := invalid.Validate(); err == nil {
		t.Fatal("invalid config accepted")
	}
}

func TestValidateRejectsUnsafeAdministrativeOriginAndToken(t *testing.T) {
	t.Parallel()
	cfg := Config{
		ListenAddress: "127.0.0.1:8080", DatabaseURL: "postgres://localhost/latchway",
		Role: RoleAll, LogLevel: "info", ShutdownTimeout: time.Second,
		ReadTimeout: time.Second, IdleTimeout: time.Second, DBMaxConnections: 2,
		DBCompletionConnections: 1,
		PublicOrigin:            "http://gateway.example.test/path", AdminBootstrapToken: "short",
		AdminSessionLifetime: time.Minute,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("unsafe administrative configuration accepted")
	}
}

func TestValidateRejectsBootstrapTokenBeyondContractLimit(t *testing.T) {
	t.Parallel()
	cfg := Config{
		ListenAddress: "127.0.0.1:8080", DatabaseURL: "postgres://localhost/latchway",
		Role: RoleAll, LogLevel: "info", ShutdownTimeout: time.Second,
		ReadTimeout: time.Second, IdleTimeout: time.Second, DBMaxConnections: 2,
		DBCompletionConnections: 1,
		PublicOrigin:            "http://127.0.0.1:8080", AdminBootstrapToken: strings.Repeat("x", 2049),
		AdminSessionLifetime: time.Hour,
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "32 and 2048 bytes") {
		t.Fatalf("overlong bootstrap token error = %v", err)
	}
}

func TestLoadRejectsMalformedEnvironment(t *testing.T) {
	t.Setenv("LATCHWAY_DATABASE_URL", "postgres://localhost/latchway")
	t.Setenv("LATCHWAY_MIGRATE_ON_START", "sometimes")
	if _, err := Load(); err == nil {
		t.Fatal("malformed boolean accepted")
	}
}

func TestDefaultDBCompletionConnections(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		total        int
		wantRegular  int
		wantComplete int
	}{
		{total: 2, wantRegular: 1, wantComplete: 1},
		{total: 3, wantRegular: 2, wantComplete: 1},
		{total: 20, wantRegular: 15, wantComplete: 5},
		{total: 32, wantRegular: 24, wantComplete: 8},
	} {
		completion := defaultDBCompletionConnections(test.total)
		if completion != test.wantComplete {
			t.Errorf("defaultDBCompletionConnections(%d) = %d, want %d", test.total, completion, test.wantComplete)
		}
		if regular := test.total - completion; regular != test.wantRegular {
			t.Errorf("regular connections for total %d = %d, want %d", test.total, regular, test.wantRegular)
		}
	}
}

func TestLoadDerivesAndOverridesCompletionConnections(t *testing.T) {
	t.Setenv("LATCHWAY_DATABASE_URL", "postgres://localhost/latchway")
	t.Setenv("LATCHWAY_DB_MAX_CONNECTIONS", "32")
	t.Setenv("LATCHWAY_DB_COMPLETION_CONNECTIONS", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.DBCompletionConnections != 8 {
		t.Fatalf("default completion connections = %d, want 8", cfg.DBCompletionConnections)
	}

	t.Setenv("LATCHWAY_DB_COMPLETION_CONNECTIONS", "6")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load() with override error: %v", err)
	}
	if cfg.DBCompletionConnections != 6 {
		t.Fatalf("overridden completion connections = %d, want 6", cfg.DBCompletionConnections)
	}
}

func TestLoadRejectsMalformedCompletionConnections(t *testing.T) {
	t.Setenv("LATCHWAY_DATABASE_URL", "postgres://localhost/latchway")
	t.Setenv("LATCHWAY_DB_COMPLETION_CONNECTIONS", "several")

	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "LATCHWAY_DB_COMPLETION_CONNECTIONS") {
		t.Fatalf("malformed completion connections error = %v, want named environment rejection", err)
	}
}

func TestLoadRejectsConnectionIntegersOutsideInt32(t *testing.T) {
	for _, key := range []string{"LATCHWAY_DB_MAX_CONNECTIONS", "LATCHWAY_DB_COMPLETION_CONNECTIONS"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv("LATCHWAY_DATABASE_URL", "postgres://localhost/latchway")
			t.Setenv(key, "4294967316")

			if _, err := Load(); err == nil || !strings.Contains(err.Error(), key+" must be an integer") {
				t.Fatalf("out-of-range %s error = %v, want named integer rejection", key, err)
			}
		})
	}
}

func TestValidateRejectsUnsafeCompletionPartition(t *testing.T) {
	t.Parallel()

	valid := Config{
		ListenAddress: "127.0.0.1:8080", DatabaseURL: "postgres://localhost/latchway",
		Role: RoleAll, LogLevel: "info", ShutdownTimeout: time.Second,
		ReadTimeout: time.Second, IdleTimeout: time.Second, DBMaxConnections: 20,
		DBCompletionConnections: 5, PublicOrigin: "http://127.0.0.1:8080",
		AdminSessionLifetime: time.Hour,
	}
	for _, completionConnections := range []int32{0, -1, 20, 21} {
		cfg := valid
		cfg.DBCompletionConnections = completionConnections
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "completion connections") {
			t.Errorf("completion connections %d error = %v, want partition rejection", completionConnections, err)
		}
	}
}

func TestLoadReadsTheInvitationRelay(t *testing.T) {
	t.Setenv("LATCHWAY_DATABASE_URL", "postgres://localhost/latchway")
	t.Setenv("LATCHWAY_SMTP_HOST", "smtp.example.test")
	t.Setenv("LATCHWAY_SMTP_TLS", "implicit")
	t.Setenv("LATCHWAY_SMTP_USERNAME", "relay")
	t.Setenv("LATCHWAY_SMTP_PASSWORD", "test-only-relay-password")
	t.Setenv("LATCHWAY_SMTP_FROM", "Latchway <noreply@example.test>")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SMTP.Host != "smtp.example.test" || cfg.SMTP.Port != 465 || cfg.SMTP.TLS != "implicit" || cfg.SMTP.From != "Latchway <noreply@example.test>" {
		t.Fatalf("smtp=%+v", cfg.SMTP)
	}
}

func TestLoadRefusesAnIncompleteOrPlaintextRelay(t *testing.T) {
	for name, environment := range map[string]map[string]string{
		"from without host": {"LATCHWAY_SMTP_FROM": "noreply@example.test"},
		"host without from": {"LATCHWAY_SMTP_HOST": "smtp.example.test"},
		"plaintext remote":  {"LATCHWAY_SMTP_HOST": "smtp.example.test", "LATCHWAY_SMTP_FROM": "noreply@example.test", "LATCHWAY_SMTP_TLS": "none"},
		"non-numeric port":  {"LATCHWAY_SMTP_HOST": "smtp.example.test", "LATCHWAY_SMTP_FROM": "noreply@example.test", "LATCHWAY_SMTP_PORT": "submission"},
		"password, no user": {"LATCHWAY_SMTP_HOST": "smtp.example.test", "LATCHWAY_SMTP_FROM": "noreply@example.test", "LATCHWAY_SMTP_PASSWORD": "x"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("LATCHWAY_DATABASE_URL", "postgres://localhost/latchway")
			for key, value := range environment {
				t.Setenv(key, value)
			}
			if _, err := Load(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestLoadMaxRequestBodyBytes(t *testing.T) {
	t.Setenv("LATCHWAY_DATABASE_URL", "postgres://localhost/latchway")
	t.Setenv("LATCHWAY_MAX_REQUEST_BODY_BYTES", "")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.MaxRequestBodyBytes != 1<<20 {
		t.Fatalf("default max request body = %d, want %d", cfg.MaxRequestBodyBytes, 1<<20)
	}

	t.Setenv("LATCHWAY_MAX_REQUEST_BODY_BYTES", "5242880")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load() with override error: %v", err)
	}
	if cfg.MaxRequestBodyBytes != 5<<20 {
		t.Fatalf("overridden max request body = %d, want %d", cfg.MaxRequestBodyBytes, 5<<20)
	}

	for _, value := range []string{"0", "-1", "large", "104857601"} {
		t.Setenv("LATCHWAY_MAX_REQUEST_BODY_BYTES", value)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "LATCHWAY_MAX_REQUEST_BODY_BYTES") {
			t.Fatalf("max request body %q error = %v", value, err)
		}
	}
}
