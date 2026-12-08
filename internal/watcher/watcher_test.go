package watcher

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type fakeHandler struct {
	mu     sync.Mutex
	calls  []bool // valeur de final pour chaque appel
	retryN int    // nombre d'appels pour lesquels retry=true
	err    error
	notify chan struct{}
}

func newHandler() *fakeHandler { return &fakeHandler{notify: make(chan struct{}, 1000)} }

func (h *fakeHandler) Ingest(_ context.Context, final bool) (bool, error) {
	h.mu.Lock()
	h.calls = append(h.calls, final)
	retry := len(h.calls) <= h.retryN
	err := h.err
	h.mu.Unlock()
	h.notify <- struct{}{}
	return retry, err
}

func (h *fakeHandler) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.calls)
}

func (h *fakeHandler) finals() []bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]bool(nil), h.calls...)
}

func start(t *testing.T, h Handler, mod func(*Config)) (dir string, stop func()) {
	t.Helper()
	dir = t.TempDir()
	cfg := Config{Dir: dir, File: "data.xml", Handler: h, Debounce: 40 * time.Millisecond, Rescan: -1,
		MaxRetries: 2, RetryDelay: 20 * time.Millisecond, OnError: func(error) {}}
	if mod != nil {
		mod(&cfg)
	}
	w, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	stop = func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("Run ne se termine pas")
		}
	}
	t.Cleanup(stop)
	return dir, stop
}

func waitCalls(t *testing.T, h *fakeHandler, n int) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for h.count() < n {
		select {
		case <-h.notify:
		case <-deadline:
			t.Fatalf("appels = %d, attendu %d", h.count(), n)
		}
	}
}

// settle laisse passer le délai d'anti-rebond et de réaction.
func settle() { time.Sleep(250 * time.Millisecond) }

func TestInitialIngest(t *testing.T) {
	h := newHandler()
	start(t, h, nil)
	waitCalls(t, h, 1)
}

func TestBurstIsDebounced(t *testing.T) {
	h := newHandler()
	dir, _ := start(t, h, nil)
	waitCalls(t, h, 1)
	p := filepath.Join(dir, "data.xml")
	for i := 0; i < 8; i++ {
		os.WriteFile(p, []byte("<a/>"), 0o600)
		time.Sleep(5 * time.Millisecond)
	}
	settle()
	if n := h.count(); n != 2 {
		t.Fatalf("appels = %d, attendu 2 (initial + 1 pour la rafale)", n)
	}
}

func TestAtomicRenameSave(t *testing.T) {
	h := newHandler()
	dir, _ := start(t, h, nil)
	waitCalls(t, h, 1)
	tmp := filepath.Join(dir, ".data.xml.swp")
	os.WriteFile(tmp, []byte("<a/>"), 0o600)
	os.Rename(tmp, filepath.Join(dir, "data.xml"))
	waitCalls(t, h, 2)
}

func TestOtherFilesIgnored(t *testing.T) {
	h := newHandler()
	dir, _ := start(t, h, nil)
	waitCalls(t, h, 1)
	for _, n := range []string{"data.xml~", ".data.xml.swp", "4913", "data.xml.tmp", ".xmlvault-abc.tmp", "autre.xml"} {
		os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600)
	}
	settle()
	if n := h.count(); n != 1 {
		t.Fatalf("appels = %d", n)
	}
}

func TestRemoveTriggers(t *testing.T) {
	h := newHandler()
	dir, _ := start(t, h, nil)
	waitCalls(t, h, 1) // l'ingestion initiale a lieu une fois la surveillance posée
	p := filepath.Join(dir, "data.xml")
	os.WriteFile(p, []byte("<a/>"), 0o600)
	waitCalls(t, h, 2)
	os.Remove(p)
	waitCalls(t, h, 3)
}

func TestRetryThenFinal(t *testing.T) {
	h := newHandler()
	h.retryN = 100 // toujours « réessaie »
	start(t, h, nil)
	waitCalls(t, h, 3)
	settle()
	got := h.finals()
	if len(got) != 3 || got[0] || got[1] || !got[2] {
		t.Fatalf("final = %v, attendu [false false true]", got)
	}
}

func TestRetryStopsWhenResolved(t *testing.T) {
	h := newHandler()
	h.retryN = 1
	start(t, h, nil)
	waitCalls(t, h, 2)
	settle()
	if got := h.finals(); len(got) != 2 || got[0] || got[1] {
		t.Fatalf("final = %v", got)
	}
}

func TestRescan(t *testing.T) {
	h := newHandler()
	start(t, h, func(c *Config) { c.Rescan = 60 * time.Millisecond })
	waitCalls(t, h, 4)
}

func TestHandlerErrorDoesNotStopWatcher(t *testing.T) {
	h := newHandler()
	h.err = errors.New("boum")
	var mu sync.Mutex
	var errs int
	dir, _ := start(t, h, func(c *Config) {
		c.OnError = func(error) { mu.Lock(); errs++; mu.Unlock() }
	})
	waitCalls(t, h, 1)
	os.WriteFile(filepath.Join(dir, "data.xml"), []byte("<a/>"), 0o600)
	waitCalls(t, h, 2)
	mu.Lock()
	defer mu.Unlock()
	if errs < 2 {
		t.Fatalf("OnError appelé %d fois", errs)
	}
}

func TestNewValidates(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("config vide acceptée")
	}
	if _, err := New(Config{Dir: "/x", File: "a/b", Handler: newHandler()}); err == nil {
		t.Fatal("nom de fichier avec séparateur accepté")
	}
}

func TestRunFailsOnMissingDir(t *testing.T) {
	w, _ := New(Config{Dir: filepath.Join(t.TempDir(), "absent"), File: "data.xml", Handler: newHandler()})
	if err := w.Run(context.Background()); err == nil {
		t.Fatal("erreur attendue")
	}
}
