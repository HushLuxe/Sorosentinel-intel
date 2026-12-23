package store_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/store"
)

// validateCase is one table entry for ValidateDatabaseURL.
type validateCase struct {
	name    string
	url     string
	wantErr bool
}

// runValidateCases runs the table and, for every rejection, additionally
// asserts the security invariants: the error message must be non-empty and
// must never echo credentials embedded in the connection string.
func runValidateCases(t *testing.T, cases []validateCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := store.ValidateDatabaseURL(tc.url)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateDatabaseURL(%q) err = %v, wantErr = %v", tc.url, err, tc.wantErr)
			}
			if err == nil {
				return
			}
			if strings.TrimSpace(err.Error()) == "" {
				t.Fatalf("ValidateDatabaseURL(%q) returned an empty error message", tc.url)
			}
			for _, secret := range credentialsIn(tc.url) {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("ValidateDatabaseURL(%q) leaked credential %q in error: %v", tc.url, secret, err)
				}
			}
		})
	}
}

// credentialsIn extracts the password from a connection string (URL userinfo
// or a DSN password=... field) so tests can assert errors never echo it back.
func credentialsIn(raw string) []string {
	var secrets []string
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		if password, ok := u.User.Password(); ok && password != "" {
			secrets = append(secrets, password)
		}
	}
	for _, field := range strings.Fields(raw) {
		key, value, ok := strings.Cut(field, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "password") {
			continue
		}
		if value = strings.Trim(strings.TrimSpace(value), `"'`); value != "" {
			secrets = append(secrets, value)
		}
	}
	return secrets
}

func TestValidateDatabaseURL(t *testing.T) {
	cases := []validateCase{
		// Permitted local/compose connections
		{"localhost with disable", "postgres://user:pass@localhost:5432/intel?sslmode=disable", false},
		{"127.0.0.1 with disable", "postgres://user:pass@127.0.0.1:5432/intel?sslmode=disable", false},
		{"::1 with disable", "postgres://user:pass@[::1]:5432/intel?sslmode=disable", false},
		{"postgres compose host with disable", "postgres://user:pass@postgres:5432/intel?sslmode=disable", false},
		{"db compose host with disable", "postgres://user:pass@db:5432/intel?sslmode=disable", false},
		{"localhost DSN", "host=localhost user=intel dbname=intel sslmode=disable", false},

		// Remote hosts with insecure sslmode rejected
		{"remote host with sslmode=disable", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=disable", true},
		{"remote host with sslmode=allow", "postgres://user:pass@sql.example.com:5432/intel?sslmode=allow", true},
		{"remote host with sslmode=prefer", "postgres://user:pass@sql.example.com:5432/intel?sslmode=prefer", true},
		{"remote host with omitted sslmode", "postgres://user:pass@sql.example.com:5432/intel", true},
		{"remote DSN with sslmode=disable", "host=10.0.0.5 sslmode=disable", true},
		{"remote DSN with sslmode=prefer", "host=sql.example.com sslmode=prefer", true},
		{"remote DSN without sslmode", "host=sql.example.com user=intel", true},

		// Remote hosts with TLS enforcement accepted
		{"remote host with sslmode=require (no certificate check)", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=require", true},
		{"remote DSN with sslmode=require", "host=sql.example.com sslmode=require", true},
		{"Cloud SQL Unix socket in the URL", "postgres://intel:pass@/intel?host=/cloudsql/proj:europe-west1:intel", false},
		{"Unix socket DSN", "host=/var/run/postgresql user=intel dbname=intel", false},
		{"remote host with sslmode=verify-ca", "postgres://user:pass@sql.example.com:5432/intel?sslmode=verify-ca", false},
		{"remote host with sslmode=verify-full", "postgres://user:pass@sql.example.com:5432/intel?sslmode=verify-full", false},
		{"remote DSN with verify-full", "host=sql.example.com sslmode=verify-full", false},

		// Invalid inputs
		{"empty string", "", true},
		{"malformed url", "not-a-valid-url-or-dsn :///", true},
	}

	runValidateCases(t, cases)
}

func TestValidateDatabaseURLIPv4(t *testing.T) {
	cases := []validateCase{
		// Remote IPv4 addresses: insecure sslmodes are refused with and without a port.
		{"10.0.0.5 with port and disable", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=disable", true},
		{"10.0.0.5 without port and disable", "postgres://user:pass@10.0.0.5/intel?sslmode=disable", true},
		{"192.0.2.10 with port and allow", "postgres://user:pass@192.0.2.10:5432/intel?sslmode=allow", true},
		{"192.0.2.10 without port and prefer", "postgres://user:pass@192.0.2.10/intel?sslmode=prefer", true},
		{"10.0.0.5 with require", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=require", true},
		{"10.0.0.5 with omitted sslmode", "postgres://user:pass@10.0.0.5:5432/intel", true},
		{"10.0.0.5 with unknown sslmode", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=bogus", true},
		{"192.0.2.10 with verify-none", "postgres://user:pass@192.0.2.10:5432/intel?sslmode=verify-none", true},
		{"10.0.0.5 with verify-ca", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=verify-ca", false},
		{"192.0.2.10 with verify-full", "postgres://user:pass@192.0.2.10:5432/intel?sslmode=verify-full", false},

		// postgresql:// is treated exactly like postgres://.
		{"192.0.2.10 postgresql scheme with disable", "postgresql://user:pass@192.0.2.10:5432/intel?sslmode=disable", true},
		{"192.0.2.10 postgresql scheme with verify-ca", "postgresql://user:pass@192.0.2.10:5432/intel?sslmode=verify-ca", false},

		// Key-value DSN form.
		{"10.0.0.5 DSN with disable", "host=10.0.0.5 user=intel dbname=intel sslmode=disable", true},
		{"192.0.2.10 DSN with allow", "host=192.0.2.10 user=intel dbname=intel sslmode=allow", true},
		{"10.0.0.5 DSN with prefer", "host=10.0.0.5 user=intel dbname=intel sslmode=prefer", true},
		{"192.0.2.10 DSN with require", "host=192.0.2.10 user=intel dbname=intel sslmode=require", true},
		{"10.0.0.5 DSN with omitted sslmode", "host=10.0.0.5 user=intel dbname=intel", true},
		{"10.0.0.5 DSN with unknown sslmode", "host=10.0.0.5 user=intel dbname=intel sslmode=bogus", true},
		{"192.0.2.10 DSN with verify-ca", "host=192.0.2.10 user=intel dbname=intel sslmode=verify-ca", false},
		{"10.0.0.5 DSN with verify-full", "host=10.0.0.5 user=intel dbname=intel sslmode=verify-full", false},

		// Credentials must not leak into the rejection message.
		{"10.0.0.5 with secret password and disable", "postgres://user:supersecretpw@10.0.0.5:5432/intel?sslmode=disable", true},
	}

	runValidateCases(t, cases)
}

func TestValidateDatabaseURLIPv6(t *testing.T) {
	cases := []validateCase{
		// Remote IPv6 addresses in URLs, bracketed with and without a port.
		{"[2001:db8::1]:5432 with disable", "postgres://user:pass@[2001:db8::1]:5432/intel?sslmode=disable", true},
		{"[2001:db8::1]:5432 with require", "postgres://user:pass@[2001:db8::1]:5432/intel?sslmode=require", true},
		{"[2001:db8::1]:5432 with omitted sslmode", "postgres://user:pass@[2001:db8::1]:5432/intel", true},
		{"[2001:db8::1]:5432 with allow", "postgres://user:pass@[2001:db8::1]:5432/intel?sslmode=allow", true},
		{"[2001:db8::1]:5432 with unknown sslmode", "postgres://user:pass@[2001:db8::1]:5432/intel?sslmode=bogus", true},
		{"[2001:db8::1]:5432 with verify-full", "postgres://user:pass@[2001:db8::1]:5432/intel?sslmode=verify-full", false},
		{"[2001:db8::1]:5432 with verify-ca", "postgres://user:pass@[2001:db8::1]:5432/intel?sslmode=verify-ca", false},
		{"[2001:db8::1] without port and disable", "postgres://user:pass@[2001:db8::1]/intel?sslmode=disable", true},
		{"[2001:db8::1] without port and verify-full", "postgres://user:pass@[2001:db8::1]/intel?sslmode=verify-full", false},

		// Key-value DSN form with an unbracketed IPv6 host.
		{"2001:db8::1 DSN with disable", "host=2001:db8::1 user=intel dbname=intel sslmode=disable", true},
		{"2001:db8::1 DSN with require", "host=2001:db8::1 user=intel dbname=intel sslmode=require", true},
		{"2001:db8::1 DSN with omitted sslmode", "host=2001:db8::1 user=intel dbname=intel", true},
		{"2001:db8::1 DSN with prefer", "host=2001:db8::1 user=intel dbname=intel sslmode=prefer", true},
		{"2001:db8::1 DSN with verify-full", "host=2001:db8::1 user=intel dbname=intel sslmode=verify-full", false},
		{"2001:db8::1 DSN with verify-ca", "host=2001:db8::1 user=intel dbname=intel sslmode=verify-ca", false},
	}

	runValidateCases(t, cases)
}

func TestValidateDatabaseURLLoopbackAndHostCase(t *testing.T) {
	cases := []validateCase{
		// Loopback and compose service names are local regardless of sslmode.
		{"[::1] without port and disable", "postgres://user:pass@[::1]/intel?sslmode=disable", false},
		{"[::1] with require", "postgres://user:pass@[::1]:5432/intel?sslmode=require", false},
		{"::1 DSN with disable", "host=::1 user=intel dbname=intel sslmode=disable", false},
		{"::1 DSN with require", "host=::1 user=intel dbname=intel sslmode=require", false},
		{"[::1] DSN with disable", "host=[::1] user=intel dbname=intel sslmode=disable", false},
		{"127.0.0.1 with omitted sslmode", "postgres://user:pass@127.0.0.1:5432/intel", false},
		{"localhost with require", "postgres://user:pass@localhost:5432/intel?sslmode=require", false},
		{"LOCALHOST with disable", "postgres://user:pass@LOCALHOST:5432/intel?sslmode=disable", false},
		{"Postgres with disable", "postgres://user:pass@Postgres:5432/intel?sslmode=disable", false},
		{"DB with disable", "postgres://user:pass@DB:5432/intel?sslmode=disable", false},
		{"LOCALHOST DSN with disable", "host=LOCALHOST user=intel dbname=intel sslmode=disable", false},

		// Unix sockets stay local no matter the sslmode.
		{"Cloud SQL socket URL with disable", "postgres://intel:pass@/intel?host=/cloudsql/proj:europe-west1:intel&sslmode=disable", false},
		{"Unix socket DSN with require", "host=/var/run/postgresql user=intel sslmode=require", false},
		{"Cloud SQL socket DSN with disable", "host=/cloudsql/proj:region:inst user=intel sslmode=disable", false},

		// Hostname casing is normalised, so the host classification is case-insensitive.
		{"SQL.EXAMPLE.COM with lowercase verify-full", "postgres://user:pass@SQL.EXAMPLE.COM:5432/intel?sslmode=verify-full", false},
		{"SQL.EXAMPLE.COM with lowercase disable", "postgres://user:pass@SQL.EXAMPLE.COM:5432/intel?sslmode=disable", true},
		{"SQL.EXAMPLE.COM DSN with verify-full", "host=SQL.EXAMPLE.COM user=intel sslmode=verify-full", false},

		// pgx validates sslmode spellings case-sensitively while parsing, so the
		// mixed/upper-case values fail closed before tls.go can normalise them.
		{"SQL.EXAMPLE.COM with sslmode=VERIFY-FULL", "postgres://user:pass@SQL.EXAMPLE.COM:5432/intel?sslmode=VERIFY-FULL", true},
		{"SQL.EXAMPLE.COM with sslmode=Verify-CA", "postgres://user:pass@SQL.EXAMPLE.COM:5432/intel?sslmode=Verify-CA", true},
		{"SQL.EXAMPLE.COM with sslmode=DISABLE", "postgres://user:pass@SQL.EXAMPLE.COM:5432/intel?sslmode=DISABLE", true},
		{"SQL.EXAMPLE.COM DSN with sslmode=VERIFY-FULL", "host=SQL.EXAMPLE.COM user=intel sslmode=VERIFY-FULL", true},
	}

	runValidateCases(t, cases)
}

func TestValidateDatabaseURLEncodedQueryParameters(t *testing.T) {
	cases := []validateCase{
		{"URL-encoded disable", "postgres://user:pass@sql.example.com:5432/intel?sslmode=%64isable", true},
		{"URL-encoded require", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=%72equire", true},
		{"URL-encoded verify-full", "postgres://user:pass@sql.example.com:5432/intel?sslmode=verify%2Dfull", false},
		{"URL-encoded verify-ca", "postgres://user:pass@sql.example.com:5432/intel?sslmode=verify%2Dca", false},
		{"URL-encoded padded disable", "postgres://user:pass@sql.example.com:5432/intel?sslmode=%20disable%20", true},
		{"URL-encoded Cloud SQL Unix socket", "postgres://intel:pass@/intel?host=%2Fcloudsql%2Fproj%3Aeurope-west1%3Aintel&sslmode=disable", false},
		{"remote host via query param with URL-encoded disable", "postgres://intel:pass@/intel?host=10.0.0.5&sslmode=%64isable", true},
	}

	runValidateCases(t, cases)
}

func TestValidateDatabaseURLMultiHostAndQuoting(t *testing.T) {
	cases := []validateCase{
		// A multi-host list is remote if even one host is remote.
		{"DSN mixed local and remote with disable", "host=localhost,10.0.0.5 user=intel dbname=intel sslmode=disable", true},
		{"DSN all local with disable", "host=localhost,127.0.0.1 user=intel dbname=intel sslmode=disable", false},
		{"DSN mixed local and remote with verify-full", "host=localhost,sql.example.com user=intel dbname=intel sslmode=verify-full", false},
		{"URL mixed local and remote with disable", "postgres://user:pass@localhost,10.0.0.5:5432/intel?sslmode=disable", true},
		{"URL all local with disable", "postgres://user:pass@localhost,127.0.0.1:5432/intel?sslmode=disable", false},
		{"URL mixed local and remote with verify-full", "postgres://user:pass@localhost,sql.example.com:5432/intel?sslmode=verify-full", false},

		// Quoted DSN values.
		{"single-quoted host with disable", "host='sql.example.com' sslmode='disable'", true},
		{"single-quoted host with verify-full", "host='sql.example.com' sslmode='verify-full'", false},
		// pgx's keyword/value parser, like libpq, only understands single quotes,
		// so a double-quoted value is a parse error rather than a remote host: fail closed.
		{"double-quoted host with verify-full", `host="sql.example.com" sslmode="verify-full"`, true},

		// Unknown sslmode and empty input.
		{"DSN with unknown sslmode", "host=sql.example.com sslmode=bogus", true},
		{"whitespace-only URL", "   ", true},
	}

	runValidateCases(t, cases)
}

func TestValidateDatabaseURLErrorMessages(t *testing.T) {
	cases := []validateCase{
		{"remote URL with disable and password", "postgres://user:pass@10.0.0.5:5432/intel?sslmode=disable", true},
		{"remote URL with require and secret password", "postgres://user:supersecretpw@sql.example.com:5432/intel?sslmode=require", true},
		{"remote DSN with disable and secret password", "host=10.0.0.5 user=intel password=supersecretpw sslmode=disable", true},
	}

	runValidateCases(t, cases)

	// Pin the redaction invariant explicitly for the exact secrets used above.
	for _, raw := range []string{
		"postgres://user:pass@10.0.0.5:5432/intel?sslmode=disable",
		"postgres://user:supersecretpw@sql.example.com:5432/intel?sslmode=require",
		"host=10.0.0.5 user=intel password=supersecretpw sslmode=disable",
	} {
		err := store.ValidateDatabaseURL(raw)
		if err == nil {
			t.Fatalf("ValidateDatabaseURL(%q) err = nil, want rejection", raw)
		}
		msg := err.Error()
		if strings.TrimSpace(msg) == "" {
			t.Fatalf("ValidateDatabaseURL(%q) returned an empty error message", raw)
		}
		for _, secret := range []string{"pass", "supersecretpw"} {
			if strings.Contains(msg, secret) {
				t.Fatalf("ValidateDatabaseURL(%q) error leaks %q: %v", raw, secret, err)
			}
		}
	}
}
