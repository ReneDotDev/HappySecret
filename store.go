package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var errGone = errors.New("secret unavailable")
var errConflict = errors.New("ID already reserved")

const maxTTL = 7 * 24 * time.Hour

type envelope struct {
	Version    int    `json:"v"`
	Algorithm  string `json:"algorithm"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	ExpiresAt  string `json:"expiresAt"`
	MaxViews   int    `json:"maxViews"`
}
type record struct {
	Envelope      *envelope `json:"envelope,omitempty"`
	Remaining     int       `json:"remainingViews"`
	ReservedUntil time.Time `json:"reservedUntil"`
}
type store struct {
	mu   sync.Mutex
	dir  string
	lock *os.File
	now  func() time.Time
}

func openStore(dir string) (*store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	lock, err := lockDirectory(dir)
	if err != nil {
		return nil, err
	}
	s := &store{dir: dir, lock: lock, now: time.Now}
	if err := s.cleanup(); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}
func (s *store) close()                { s.lock.Close() }
func (s *store) path(id string) string { return filepath.Join(s.dir, id+".json") }
func (s *store) read(id string) (record, error) {
	var r record
	b, err := os.ReadFile(s.path(id))
	if err != nil {
		return r, err
	}
	err = json.Unmarshal(b, &r)
	return r, err
}

// Persist before releasing ciphertext. A crash can lose a view, never grant an extra one.
func (s *store) write(id string, r record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".write-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), s.path(id)); err != nil {
		return err
	}
	d, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func (s *store) create(id string, e envelope) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.read(id)
	if err == nil && s.now().Before(r.ReservedUntil) {
		return errConflict
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	expiry, _ := time.Parse(time.RFC3339Nano, e.ExpiresAt)
	if !expiry.After(s.now()) {
		return errGone
	}
	return s.write(id, record{Envelope: &e, Remaining: e.MaxViews, ReservedUntil: expiry.Add(maxTTL)})
}
func (s *store) consume(id string) (envelope, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.read(id)
	if os.IsNotExist(err) {
		return envelope{}, 0, errGone
	}
	if err != nil {
		return envelope{}, 0, err
	}
	if r.Envelope == nil || r.Remaining < 1 {
		return envelope{}, 0, errGone
	}
	e := *r.Envelope
	expiry, err := time.Parse(time.RFC3339Nano, e.ExpiresAt)
	if err != nil {
		return envelope{}, 0, err
	}
	if !expiry.After(s.now()) {
		r.Envelope = nil
		r.Remaining = 0
		if err := s.write(id, r); err != nil {
			return envelope{}, 0, err
		}
		return envelope{}, 0, errGone
	}
	r.Remaining--
	if r.Remaining == 0 {
		r.Envelope = nil
	}
	if err := s.write(id, r); err != nil {
		return envelope{}, 0, err
	}
	return e, r.Remaining, nil
}

// Destroy retains the reservation so a previously shared ID cannot be reused.
func (s *store) destroy(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.read(id)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if r.Envelope == nil {
		return nil
	}
	r.Envelope = nil
	r.Remaining = 0
	return s.write(id, r)
}
func (s *store) cleanup() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		// Recover orphaned atomic-write files after an interrupted process.
		if strings.HasPrefix(name, ".write-") {
			if err := os.Remove(filepath.Join(s.dir, name)); err != nil {
				return err
			}
			continue
		}
		if len(name) != 69 || filepath.Ext(name) != ".json" || !idPattern.MatchString(name[:64]) {
			continue
		}
		id := name[:64]
		r, err := s.read(id)
		if err != nil {
			return fmt.Errorf("cannot read secret record: %w", err)
		}
		if !s.now().Before(r.ReservedUntil) {
			if err := os.Remove(s.path(id)); err != nil {
				return err
			}
			continue
		}
		if r.Envelope != nil {
			expiry, err := time.Parse(time.RFC3339Nano, r.Envelope.ExpiresAt)
			if err != nil {
				return err
			}
			if !expiry.After(s.now()) {
				r.Envelope = nil
				r.Remaining = 0
				if err := s.write(id, r); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
func (s *store) cleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.cleanup(); err != nil {
				fmt.Fprintln(os.Stderr, "HappySecret: storage cleanup failed")
			}
		}
	}
}
