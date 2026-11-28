// Package store persists tamper-evident SHA-256 hash-chained BAS simulation runs.
package store

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/luminariadev/ancalagon/internal/schema"
)

// RunEntry records one Scorecard execution inside the tamper-evident NDJSON ledger.
type RunEntry struct {
	Seq            int     `json:"seq"`
	Timestamp      string  `json:"timestamp"`
	Campaign       string  `json:"campaign"`
	Grade          string  `json:"grade"`
	DetectionRate  float64 `json:"detection_rate_pct"`
	FalsePosRate   float64 `json:"false_positive_rate_pct"`
	TotalScenarios int     `json:"total_scenarios"`
	GapCount       int     `json:"gap_count"`
	PrevHash       string  `json:"prev_hash"`
	EntryHash      string  `json:"entry_hash"`
}

// Store provides thread-safe append, read, and hash-chain verification over sim-runs.ndjson.
type Store struct {
	path string
	mu   sync.Mutex
}

// DefaultHistoryPath returns ~/.ancalagon/sim-runs.ndjson.
func DefaultHistoryPath() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return filepath.Join(".ancalagon", "sim-runs.ndjson")
	}
	return filepath.Join(home, ".ancalagon", "sim-runs.ndjson")
}

// Open opens (without creating until Append) a hash-chained NDJSON store at path.
func Open(path string) *Store {
	if strings.TrimSpace(path) == "" {
		path = DefaultHistoryPath()
	}
	return &Store{path: path}
}

// Append writes a new hash-chained run record for card.
func (s *Store) Append(card schema.Scorecard) (RunEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return RunEntry{}, fmt.Errorf("create history dir: %w", err)
	}

	entries, err := s.readLocked()
	if err != nil {
		return RunEntry{}, err
	}

	seq := len(entries) + 1
	prev := "genesis"
	if len(entries) > 0 {
		prev = entries[len(entries)-1].EntryHash
	}

	entry := RunEntry{
		Seq:            seq,
		Timestamp:      card.GeneratedAt,
		Campaign:       card.Campaign,
		Grade:          card.Grade,
		DetectionRate:  card.DetectionRatePct,
		FalsePosRate:   card.FalsePositiveRatePct,
		TotalScenarios: card.TotalScenarios,
		GapCount:       card.GapCount,
		PrevHash:       prev,
	}
	entry.EntryHash = computeEntryHash(entry)

	raw, err := json.Marshal(entry)
	if err != nil {
		return RunEntry{}, err
	}

	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return RunEntry{}, fmt.Errorf("open history store: %w", err)
	}
	defer f.Close()

	if _, err := fmt.Fprintf(f, "%s\n", raw); err != nil {
		return RunEntry{}, fmt.Errorf("append history record: %w", err)
	}
	return entry, nil
}

// List returns up to limit most recent runs (newest first).
func (s *Store) List(limit int) ([]RunEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := s.readLocked()
	if err != nil {
		return nil, err
	}
	if limit > 0 && len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}
	out := make([]RunEntry, 0, len(entries))
	for i := len(entries) - 1; i >= 0; i-- {
		out = append(out, entries[i])
	}
	return out, nil
}

// VerifyChain validates SHA-256 prev_hash links and digest integrity for all stored records.
func (s *Store) VerifyChain() (count int, verified bool, reason string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := s.readLocked()
	if err != nil {
		return 0, false, err.Error(), err
	}
	if len(entries) == 0 {
		return 0, true, "empty ledger", nil
	}

	expectedPrev := "genesis"
	for i, e := range entries {
		if e.Seq != i+1 {
			return len(entries), false, fmt.Sprintf("sequence mismatch at line %d", i+1), nil
		}
		if e.PrevHash != expectedPrev {
			return len(entries), false, fmt.Sprintf("prev_hash mismatch at seq %d", e.Seq), nil
		}
		if e.EntryHash != computeEntryHash(e) {
			return len(entries), false, fmt.Sprintf("entry digest tamper detected at seq %d", e.Seq), nil
		}
		expectedPrev = e.EntryHash
	}
	return len(entries), true, fmt.Sprintf("verified %d hash-chained entries", len(entries)), nil
}

func (s *Store) readLocked() ([]RunEntry, error) {
	f, err := os.Open(s.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open history store: %w", err)
	}
	defer f.Close()

	var out []RunEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e RunEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("corrupt ledger line: %w", err)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

func computeEntryHash(e RunEntry) string {
	payload := fmt.Sprintf("%d|%s|%s|%s|%.1f|%.1f|%d|%d|%s",
		e.Seq, e.Timestamp, e.Campaign, e.Grade, e.DetectionRate, e.FalsePosRate, e.TotalScenarios, e.GapCount, e.PrevHash)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}
