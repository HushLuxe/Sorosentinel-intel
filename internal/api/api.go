// Package api serves Intel's public read API (PRD I-5,
// schemas/openapi/intel.v1.yaml): entity signals and the published signed
// snapshots. It uses only net/http and reads through the Store interface.
//
// Public output is an allowlist: response types mirror the JSON Schemas field
// for field, internal verdict levels are mapped by signal.ToPublic, and text
// comes only from the wording renderer (fail closed: facts without prose).
// Errors use one envelope, {"error":{"code","message","request_id"}}: a
// machine-readable code from errorCatalog, that code's fixed message (which
// never echoes request input), and the request ID also sent as X-Request-Id
// and logged. Logs carry the route pattern, status and timing, never paths,
// bodies or addresses.
// Rate limiting is the gateway's job (v1 cut list).
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/monitoring"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/store"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/wording"
)

// Store is what the API reads. *store.Postgres implements it.
type Store interface {
	LookupEntities(ctx context.Context, keys []store.LookupKey) ([]store.LookupResult, error)
	// Snapshot returns the recorded row for version, or the latest when version is 0.
	Snapshot(ctx context.Context, network entity.Network, version uint64) (store.SnapshotRecord, error)
	// Allowances returns the SEP-41 allowance projection for one account.
	Allowances(ctx context.Context, network entity.Network, owner string) (store.AllowancePage, error)
}

var _ Store = (*store.Postgres)(nil)

const (
	// MaxBatch is the batchGet limit (maxItems in the OpenAPI document).
	MaxBatch = store.MaxLookupKeys
	// MaxBodyBytes caps a request body; 100 entities fit with a wide margin.
	MaxBodyBytes = 64 << 10
	// DefaultMaxSnapshotBytes caps a snapshot file the API will serve.
	DefaultMaxSnapshotBytes = 64 << 20
	// DefaultRequestTimeout bounds the store work of one request.
	DefaultRequestTimeout = 5 * time.Second
)

type Config struct {
	Store       Store
	Renderer    *wording.Renderer
	SnapshotDir string // where cmd/intel-worker writes the signed snapshot files
	// Now gives as_of for entities without a verdict. Defaults to time.Now.
	Now              func() time.Time
	Log              *slog.Logger
	RequestTimeout   time.Duration
	MaxSnapshotBytes int64
	// RateLimit is allowed requests per second per IP (0 uses DefaultRateLimit, <0 disables).
	RateLimit float64
	// BurstLimit is the maximum token bucket capacity per IP (0 uses DefaultBurstLimit).
	BurstLimit int
	// TrustedProxies are the load balancer or gateway addresses whose
	// X-Forwarded-For is believed when identifying the client. Empty means the
	// connecting address is the client.
	TrustedProxies []netip.Prefix
	// AllowedOrigins are exact browser origins allowed to call the API. Empty
	// disables CORS headers. Wildcards are rejected so credentials are never
	// exposed to every origin.
	AllowedOrigins []string
}

type Server struct {
	cfg     Config
	mux     *http.ServeMux
	snap    snapshotCache
	limiter *ipRateLimiter
}

func New(cfg Config) (*Server, error) {
	if cfg.Store == nil || cfg.Renderer == nil || cfg.SnapshotDir == "" {
		return nil, errors.New("api: store, renderer and snapshot directory are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = DefaultRequestTimeout
	}
	if cfg.MaxSnapshotBytes <= 0 {
		cfg.MaxSnapshotBytes = DefaultMaxSnapshotBytes
	}
	for _, origin := range cfg.AllowedOrigins {
		if origin == "" || strings.Contains(origin, "*") {
			return nil, errors.New("api: CORS origins must be exact, not wildcards")
		}
	}
	s := &Server{cfg: cfg, mux: http.NewServeMux()}
	if cfg.RateLimit >= 0 {
		rate := cfg.RateLimit
		if rate == 0 {
			rate = DefaultRateLimit
		}
		burst := cfg.BurstLimit
		if burst <= 0 {
			burst = DefaultBurstLimit
		}
		s.limiter = newIPRateLimiter(rate, burst, s.cfg.Now)
	}
	// Methods are checked in the handlers so 404 and 405 are JSON too.
	s.mux.HandleFunc("/v1/entities/{type}/{id}", s.only(http.MethodGet, s.getEntity))
	// An empty trailing id segment ("/v1/entities/account/") is a malformed id,
	// not a missing route: route it to the same handler so it returns 400
	// (invalid_key) rather than 404.
	s.mux.HandleFunc("/v1/entities/{type}/{$}", s.only(http.MethodGet, s.getEntity))
	s.mux.HandleFunc("/v1/entities:batchGet", s.only(http.MethodPost, s.batchGet))
	s.mux.HandleFunc("/v1/allowances/{account}", s.only(http.MethodGet, s.getAllowances))
	s.mux.HandleFunc("/v1/snapshots/latest", s.only(http.MethodGet, s.getLatestSnapshot))
	s.mux.HandleFunc("/v1/snapshots/{version}", s.only(http.MethodGet, s.getSnapshot))
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, codeNotFound)
	})
	return s, nil
}

// Handler returns the API with its middleware. withRequestID is outermost so
// every response, a recovered panic's included, carries the same ID as its log line.
func (s *Server) Handler() http.Handler {
	return withRequestID(s.recoverer(s.logRequests(securityHeaders(s.cors(s.withRateLimit(s.withTimeout(s.mux)))))))
}

// cors adds headers only for origins in the configured allowlist. Preflight
// requests answer 204 before method routing; every other request continues to
// the handlers. The allowlist never contains "*", so credentials are never
// paired with a wildcard origin.
func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" || !s.originAllowed(origin) {
			next.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		h.Add("Vary", "Origin")
		h.Set("Access-Control-Allow-Origin", origin)
		h.Set("Access-Control-Allow-Credentials", "true")
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			h.Set("Access-Control-Allow-Methods", "GET, POST")
			h.Set("Access-Control-Allow-Headers", "Content-Type")
			h.Add("Vary", "Access-Control-Request-Method")
			h.Add("Vary", "Access-Control-Request-Headers")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) originAllowed(origin string) bool {
	for _, allowed := range s.cfg.AllowedOrigins {
		if origin == allowed {
			return true
		}
	}
	return false
}

// HTTPServer returns a server with timeouts suitable for hostile clients.
// TLS terminates at the gateway.
func HTTPServer(addr string, h http.Handler, log *slog.Logger) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
}

// Error codes. Every error response is
// {"error":{"code":"<code>","message":"<fixed message>","request_id":"<id>"}}.
// The codes are documented in schemas/openapi/intel.v1.yaml (ErrorCode).
const (
	codeNotFound         = "not_found"
	codeMethodNotAllowed = "method_not_allowed"
	codeInvalidQuery     = "invalid_query"
	codeInvalidVersion   = "invalid_version"
	codeInvalidBody      = "invalid_body"
	codeBodyTooLarge     = "body_too_large"
	codeUnsupportedMedia = "unsupported_media_type"
	codeTooManyEntities  = "too_many_entities"
	codeRateLimited      = "rate_limited"
	codeInternal         = "internal"
	codeUnavailable      = "unavailable"
)

// errorCatalog is every code the API returns and its message. A message is
// fixed per code: it describes what was wrong with the request (or that the
// server failed), never an entity, and never echoes request input. The entity
// codes are entity.ErrorCode values, shared with the other repos.
var errorCatalog = map[string]string{
	codeNotFound:                         "No resource exists at this path.",
	codeMethodNotAllowed:                 "This path does not accept the request method; see the Allow header.",
	codeInvalidQuery:                     "The query string is malformed or repeats a parameter.",
	codeInvalidVersion:                   "The snapshot version must be a positive integer.",
	codeInvalidBody:                      "The request body is not a valid batchGet request.",
	codeBodyTooLarge:                     "The request body exceeds the size limit.",
	codeUnsupportedMedia:                 "The request body must be application/json.",
	codeTooManyEntities:                  "The batch exceeds the maximum number of entities.",
	codeRateLimited:                      "Too many requests; retry after the Retry-After interval.",
	codeInternal:                         "The server could not complete the request.",
	codeUnavailable:                      "The request timed out; retry later.",
	string(entity.ErrUnknownNetwork):     "The network must be public or testnet.",
	string(entity.ErrUnknownType):        "The entity type is not supported.",
	string(entity.ErrInvalidKey):         "The entity key is not a valid canonical key for its type.",
	string(entity.ErrMuxedNotNormalized): "Muxed accounts must be sent as their underlying G account.",
	string(entity.ErrNonASCII):           "The entity key contains non-ASCII characters.",
}

type errorBody struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
}

// requestIDHeader carries the request's ID on every response.
const requestIDHeader = "X-Request-Id"

// withRequestID assigns each request a fresh ID. A client-sent ID is ignored:
// it would be untrusted text in logs and responses.
func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(requestIDHeader, newRequestID())
		next.ServeHTTP(w, r)
	})
}

// writeError writes the error envelope. A code missing from errorCatalog is a
// programming error; it is reported as internal rather than sent without a message.
func writeError(w http.ResponseWriter, status int, code string) {
	message, ok := errorCatalog[code]
	if !ok {
		status, code, message = http.StatusInternalServerError, codeInternal, errorCatalog[codeInternal]
	}
	writeJSON(w, status, errorBody{Error: errorDetail{
		Code: code, Message: message, RequestID: w.Header().Get(requestIDHeader),
	}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		// The envelope's strings are fixed or hex, so this fallback is valid JSON.
		status, body = http.StatusInternalServerError, []byte(`{"error":{"code":"`+codeInternal+
			`","message":"`+errorCatalog[codeInternal]+`","request_id":"`+w.Header().Get(requestIDHeader)+`"}}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	w.Write(append(body, '\n')) //nolint:errcheck // the client may have gone
}

// storeFailed maps a store error to 503 (timeout) or 500. A failed lookup is
// always an error response, never a no_signals result.
func (s *Server) storeFailed(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(r.Context().Err(), context.DeadlineExceeded) {
		writeError(w, http.StatusServiceUnavailable, codeUnavailable)
		return
	}
	s.cfg.Log.Error("store read failed", "route", r.Pattern, "err", err)
	writeError(w, http.StatusInternalServerError, codeInternal)
}

func (s *Server) only(method string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			w.Header().Set("Allow", method)
			writeError(w, http.StatusMethodNotAllowed, codeMethodNotAllowed)
			return
		}
		h(w, r)
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-site")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withTimeout(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), s.cfg.RequestTimeout)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += n
	return n, err
}

// logRequests logs the matched route pattern (never the path, which holds
// addresses), status, size and duration.
func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		var pattern string
		defer func() {
			s.cfg.Log.Info("request", "request_id", w.Header().Get(requestIDHeader), "method", r.Method, "route", pattern,
				"status", sw.status, "bytes", sw.bytes, "duration_ms", time.Since(start).Milliseconds())
		}()
		_, pattern = s.mux.Handler(r)
		next.ServeHTTP(sw, r)
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				// The panic value may hold request data; it is not logged.
				s.cfg.Log.Error("handler panic", monitoring.AlertFields(monitoring.ApiPanic)...)
				writeError(w, http.StatusInternalServerError, codeInternal)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func newRequestID() string {
	b := make([]byte, 8)
	rand.Read(b) //nolint:errcheck // crypto/rand.Read does not fail on supported platforms
	return hex.EncodeToString(b)
}
