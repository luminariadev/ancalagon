// Package server hosts Ancalagon's hardened loopback Liquid Glass Web UI, REST API, and SSE stream.
package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/luminariadev/ancalagon/internal/advisor"
	"github.com/luminariadev/ancalagon/internal/report"
	"github.com/luminariadev/ancalagon/internal/scenarios"
	"github.com/luminariadev/ancalagon/internal/schema"
	"github.com/luminariadev/ancalagon/internal/store"
	"github.com/luminariadev/ancalagon/internal/verifier"
	"github.com/luminariadev/ancalagon/internal/webui"
)

const (
	sessionCookieName = "ancalagon_session"
	strictCSP         = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)

// Config configures the embedded Liquid Glass BAS Web UI server.
type Config struct {
	ListenAddr  string
	BinDir      string
	CustomPath  string
	HistoryPath string
	InputCard   string
	Token       string
	NoAuth      bool
	AllowRemote bool
	Concurrency int
	Timeout     time.Duration
	Resolver    verifier.BinaryResolver
	Exec        verifier.CommandRunner
}

// SSEEvent represents one real-time simulation progress event streamed to clients.
type SSEEvent struct {
	Type      string `json:"type"`
	Message   string `json:"message"`
	Timestamp string `json:"timestamp"`
}

// Server serves embedded Web UI static assets, hardened REST APIs, and live SSE telemetry.
type Server struct {
	cfg      Config
	history  *store.Store
	mu       sync.RWMutex
	active   schema.Scorecard
	hasRun   bool
	pool     []schema.Scenario
	subMu    sync.Mutex
	subs     map[chan SSEEvent]struct{}
	assetSub fs.FS
}

// New constructs a hardened Server initialized with scenarios, history ledger, and optional baseline JSON scorecard.
func New(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = "127.0.0.1:18792"
	}
	if !cfg.AllowRemote {
		if err := ensureLoopbackBind(cfg.ListenAddr); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(cfg.HistoryPath) == "" {
		cfg.HistoryPath = store.DefaultHistoryPath()
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 4
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 20 * time.Second
	}
	if !cfg.NoAuth && strings.TrimSpace(cfg.Token) == "" {
		tok, err := generateToken()
		if err != nil {
			return nil, fmt.Errorf("generate session token: %w", err)
		}
		cfg.Token = tok
	}

	pool, err := scenarios.LoadAll()
	if err != nil {
		return nil, fmt.Errorf("load embedded scenarios: %w", err)
	}
	if strings.TrimSpace(cfg.CustomPath) != "" {
		extra, err := scenarios.LoadFromFile(cfg.CustomPath)
		if err != nil {
			return nil, fmt.Errorf("load custom scenarios %s: %w", cfg.CustomPath, err)
		}
		pool = append(pool, extra...)
	}

	subFS, err := fs.Sub(webui.AssetsFS, "assets")
	if err != nil {
		return nil, fmt.Errorf("mount webui assets: %w", err)
	}

	s := &Server{
		cfg:      cfg,
		history:  store.Open(cfg.HistoryPath),
		pool:     pool,
		subs:     make(map[chan SSEEvent]struct{}),
		assetSub: subFS,
	}

	if strings.TrimSpace(cfg.InputCard) != "" {
		raw, err := os.ReadFile(cfg.InputCard)
		if err != nil {
			return nil, fmt.Errorf("read input scorecard %s: %w", cfg.InputCard, err)
		}
		var card schema.Scorecard
		if err := json.Unmarshal(raw, &card); err != nil {
			return nil, fmt.Errorf("parse input scorecard %s: %w", cfg.InputCard, err)
		}
		s.active = card
		s.hasRun = true
	} else {
		s.active = emptyBaselineScorecard(pool)
	}

	return s, nil
}

// ListenAddr returns the configured host:port address.
func (s *Server) ListenAddr() string {
	return s.cfg.ListenAddr
}

// Token returns the active bearer token (empty if NoAuth is true).
func (s *Server) Token() string {
	return s.cfg.Token
}

// Handler builds the secured HTTP handler tree.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/api/v1/auth", s.withMethodAndAuth(false, http.MethodPost, s.handleAuth))
	mux.HandleFunc("/api/v1/doctor", s.withMethodAndAuth(true, http.MethodGet, s.handleDoctor))
	mux.HandleFunc("/api/v1/scenarios", s.withMethodAndAuth(true, http.MethodGet, s.handleScenarios))
	mux.HandleFunc("/api/v1/scorecard", s.withMethodAndAuth(true, http.MethodGet, s.handleScorecard))
	mux.HandleFunc("/api/v1/run", s.withMethodAndAuth(true, http.MethodPost, s.handleRun))
	mux.HandleFunc("/api/v1/attack-matrix", s.withMethodAndAuth(true, http.MethodGet, s.handleAttackMatrix))
	mux.HandleFunc("/api/v1/history", s.withMethodAndAuth(true, http.MethodGet, s.handleHistory))
	mux.HandleFunc("/api/v1/export", s.withMethodAndAuth(true, http.MethodGet, s.handleExport))
	mux.HandleFunc("/api/v1/advisor/config", s.withMethodAndAuth(true, http.MethodGet, s.handleAdvisorConfig))
	mux.HandleFunc("/api/v1/advisor/chat", s.withMethodAndAuth(true, http.MethodPost, s.handleAdvisorChat))
	mux.HandleFunc("/api/v1/events", s.withMethodAndAuth(true, http.MethodGet, s.handleEvents))
	mux.HandleFunc("/", s.handleAssets)
	return withSecurityHeaders(mux)
}

func (s *Server) withMethodAndAuth(requireAuth bool, method string, fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if requireAuth && !s.cfg.NoAuth && !s.isAuthorized(r) {
			writeJSONError(w, http.StatusUnauthorized, "missing or invalid ancalagon bearer/session token")
			return
		}
		if method == http.MethodPost && !isSameOriginPost(r) {
			writeJSONError(w, http.StatusForbidden, "cross-origin POST blocked by anti-CSRF guard")
			return
		}
		fn(w, r)
	}
}

func isSameOriginPost(r *http.Request) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		if !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	return true
}

func (s *Server) isAuthorized(r *http.Request) bool {
	expected := strings.TrimSpace(s.cfg.Token)
	if expected == "" {
		return true
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1 {
			return true
		}
	}
	if tok := strings.TrimSpace(r.Header.Get("X-Ancalagon-Token")); tok != "" {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1 {
			return true
		}
	}
	if c, err := r.Cookie(sessionCookieName); err == nil {
		if subtle.ConstantTimeCompare([]byte(c.Value), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"tool":    schema.ToolName,
		"alias":   schema.AliasName,
		"version": schema.Version,
		"no_auth": s.cfg.NoAuth,
	})
}

func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	if s.cfg.NoAuth {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "no_auth": true})
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid auth payload")
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.Token)), []byte(s.cfg.Token)) != 1 {
		writeJSONError(w, http.StatusUnauthorized, "invalid token")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.cfg.Token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true})
}

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	statuses := verifier.Doctor(r.Context(), s.cfg.BinDir, s.cfg.Resolver, s.cfg.Exec)
	ready := 0
	for _, st := range statuses {
		if st.Status == "ready" {
			ready++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ready_count": ready,
		"total":       len(statuses),
		"tools":       statuses,
		"no_auth":     s.cfg.NoAuth,
	})
}

func (s *Server) handleScenarios(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	matched := scenarios.Filter(s.pool, q.Get("layer"), q.Get("mode"), q.Get("query"))
	writeJSON(w, http.StatusOK, map[string]any{
		"total":     len(s.pool),
		"matched":   len(matched),
		"scenarios": matched,
	})
}

func (s *Server) handleScorecard(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	card := s.active
	hasRun := s.hasRun
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"has_run":   hasRun,
		"scorecard": card,
	})
}

func (s *Server) handleRun(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Campaign    string `json:"campaign"`
		ScenarioID  string `json:"scenario_id"`
		SaveHistory *bool  `json:"save_history"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid run payload")
		return
	}

	var (
		selected     []schema.Scenario
		campaignName string
		err          error
	)
	if strings.TrimSpace(req.ScenarioID) != "" {
		sc, ok := scenarios.FindByID(s.pool, req.ScenarioID)
		if !ok {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("scenario %q not found", req.ScenarioID))
			return
		}
		selected = []schema.Scenario{sc}
		campaignName = "scenario:" + sc.ID
	} else {
		campaignName = strings.TrimSpace(req.Campaign)
		if campaignName == "" {
			campaignName = "quick"
		}
		selected, err = scenarios.ResolveCampaign(s.pool, campaignName)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	s.publish(SSEEvent{
		Type:      "run_started",
		Message:   fmt.Sprintf("Running %s (%d scenarios)", campaignName, len(selected)),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})

	card, err := verifier.RunCampaign(r.Context(), verifier.Options{
		Campaign:    campaignName,
		Scenarios:   selected,
		BinDir:      s.cfg.BinDir,
		Concurrency: s.cfg.Concurrency,
		Timeout:     s.cfg.Timeout,
		Resolver:    s.cfg.Resolver,
		Exec:        s.cfg.Exec,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	saveHist := true
	if req.SaveHistory != nil {
		saveHist = *req.SaveHistory
	}
	if saveHist {
		_, _ = s.history.Append(card)
	}

	s.mu.Lock()
	s.active = card
	s.hasRun = true
	s.mu.Unlock()

	s.publish(SSEEvent{
		Type:      "scorecard_updated",
		Message:   fmt.Sprintf("Finished %s: Grade %s (%d/%d passed, %.1f%% TPR)", card.Campaign, card.Grade, card.PassedCount, card.TotalScenarios, card.DetectionRatePct),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"has_run":   true,
		"scorecard": card,
	})
}

func (s *Server) handleAttackMatrix(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	var cardPtr *schema.Scorecard
	if s.hasRun {
		c := s.active
		cardPtr = &c
	}
	s.mu.RUnlock()

	mat := report.BuildAttackMatrix(s.pool, cardPtr)
	writeJSON(w, http.StatusOK, mat)
}

func (s *Server) handleHistory(w http.ResponseWriter, _ *http.Request) {
	count, ok, reason, err := s.history.VerifyChain()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	runs, err := s.history.List(25)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries":  count,
		"verified": ok,
		"reason":   reason,
		"runs":     runs,
	})
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	fmtStr := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if fmtStr == "" {
		fmtStr = "json"
	}

	s.mu.RLock()
	card := s.active
	hasRun := s.hasRun
	s.mu.RUnlock()

	var (
		data     []byte
		filename string
		ctype    string
		err      error
	)

	if fmtStr == "navigator" || fmtStr == "nav" {
		var cardPtr *schema.Scorecard
		if hasRun {
			cardPtr = &card
		}
		mat := report.BuildAttackMatrix(s.pool, cardPtr)
		data, err = report.RenderAttackMatrix(mat, "navigator", true)
		filename = "ancalagon-attack-navigator.json"
		ctype = "application/json; charset=utf-8"
	} else {
		fmtKind, perr := report.ParseFormat(fmtStr)
		if perr != nil {
			writeJSONError(w, http.StatusBadRequest, perr.Error())
			return
		}
		data, err = report.Render(card, fmtKind, true)
		switch fmtKind {
		case report.FormatJSON:
			filename = "ancalagon-scorecard.json"
			ctype = "application/json; charset=utf-8"
		case report.FormatMarkdown:
			filename = "ancalagon-scorecard.md"
			ctype = "text/markdown; charset=utf-8"
		case report.FormatHTML:
			filename = "ancalagon-scorecard.html"
			ctype = "text/html; charset=utf-8"
		case report.FormatSARIF:
			filename = "ancalagon-scorecard.sarif"
			ctype = "application/sarif+json; charset=utf-8"
		default:
			filename = "ancalagon-scorecard.txt"
			ctype = "text/plain; charset=utf-8"
		}
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleAdvisorConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, advisor.GetConfigStatus())
}

func (s *Server) handleAdvisorChat(w http.ResponseWriter, r *http.Request) {
	var req advisor.ChatRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid advisor chat payload")
		return
	}
	s.mu.RLock()
	card := s.active
	hasRun := s.hasRun
	s.mu.RUnlock()

	resp, err := advisor.Ask(r.Context(), req, advisor.InputContext{
		Scorecard:   card,
		HasRun:      hasRun,
		BinDir:      s.cfg.BinDir,
		CustomPath:  s.cfg.CustomPath,
		HistoryPath: s.cfg.HistoryPath,
		Resolver:    s.cfg.Resolver,
		Exec:        s.cfg.Exec,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan SSEEvent, 16)
	s.subMu.Lock()
	s.subs[ch] = struct{}{}
	s.subMu.Unlock()
	defer func() {
		s.subMu.Lock()
		delete(s.subs, ch)
		s.subMu.Unlock()
	}()

	_, _ = fmt.Fprintf(w, "event: ready\ndata: {\"status\":\"connected\"}\n\n")
	flusher.Flush()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-ch:
			raw, _ := json.Marshal(ev)
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, raw)
			flusher.Flush()
		}
	}
}

func (s *Server) handleAssets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if clean == "" || clean == "." {
		clean = "index.html"
	}
	if clean == "index.html" && !s.cfg.NoAuth {
		if qTok := strings.TrimSpace(r.URL.Query().Get("token")); qTok != "" {
			if subtle.ConstantTimeCompare([]byte(qTok), []byte(s.cfg.Token)) == 1 {
				http.SetCookie(w, &http.Cookie{
					Name:     sessionCookieName,
					Value:    s.cfg.Token,
					Path:     "/",
					HttpOnly: true,
					SameSite: http.SameSiteStrictMode,
					Secure:   r.TLS != nil,
				})
				http.Redirect(w, r, "/", http.StatusFound)
				return
			}
			writeJSONError(w, http.StatusUnauthorized, "invalid bootstrap token")
			return
		}
	}
	f, err := s.assetSub.Open(clean)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "asset not found")
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.IsDir() {
		writeJSONError(w, http.StatusNotFound, "asset not found")
		return
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed reading asset")
		return
	}
	ctype := mime.TypeByExtension(path.Ext(clean))
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ctype)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) publish(ev SSEEvent) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	for ch := range s.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		h.Set("Content-Security-Policy", strictCSP)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func ensureLoopbackBind(addr string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	hl := strings.ToLower(strings.TrimSpace(host))
	if hl == "localhost" {
		return nil
	}
	ip := net.ParseIP(hl)
	if ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing non-loopback UI bind address %q without --allow-remote", addr)
}

func generateToken() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func emptyBaselineScorecard(pool []schema.Scenario) schema.Scorecard {
	layers := make([]schema.LayerStat, 0, 7)
	counts := make(map[string]int)
	for _, sc := range pool {
		counts[strings.ToLower(sc.Layer)]++
	}
	for _, spec := range schema.RaksaCatalog() {
		layers = append(layers, schema.LayerStat{
			Layer:     spec.Layer,
			RaksaTool: spec.Binary,
			Total:     counts[spec.Layer],
		})
	}
	slices.SortFunc(layers, func(a, b schema.LayerStat) int { return strings.Compare(a.Layer, b.Layer) })
	return schema.Scorecard{
		SchemaVersion:  schema.SchemaVersion,
		Tool:           schema.ToolName,
		Version:        schema.Version,
		Campaign:       "baseline-unrun",
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		TotalScenarios: len(pool),
		Grade:          "-",
		LayerStats:     layers,
	}
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(append(raw, '\n'))
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	raw, _ := json.Marshal(map[string]string{"error": msg})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(append(raw, '\n'))
}

// ListenAndServe binds and serves the Web UI until ctx cancels.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.cfg.ListenAddr, err)
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()
	err = srv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
