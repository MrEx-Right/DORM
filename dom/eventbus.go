package dom

import (
	"encoding/json"
	"slices"
	"sync"
	"time"
)

// ==============================================================================
// DOM Event Bus — Canlı Event Yayını
// ==============================================================================
// DOMCrawler her önemli aksiyonunda (navigate, click, xhr, route) bir DOMEvent
// yayınlar. Handlers katmanı bu eventleri SSE üzerinden UI'ya iletir.
// ==============================================================================

// EventKind describes what kind of action the DOM-Crawler is performing.
type EventKind string

const (
	EventNavigate  EventKind = "navigate"  // Tarayıcı bir URL'e gitti
	EventClick     EventKind = "click"     // Bir elemente tıklandı
	EventXHR       EventKind = "xhr"       // Fetch/XHR isteği yakalandı
	EventSPARoute  EventKind = "spa_route" // SPA router route değişimi
	EventFormFound EventKind = "form"      // Bir form bulundu
	EventSkipped   EventKind = "skipped"   // Basılmadı, açılmadı ya da gönderilmedi
	EventDone      EventKind = "done"      // Crawl tamamlandı
	EventError     EventKind = "error"     // Hata oluştu
)

// DOMEvent is a single real-time event emitted during DOM crawling.
type DOMEvent struct {
	Kind      EventKind `json:"kind"`
	URL       string    `json:"url,omitempty"`       // hedef URL
	Selector  string    `json:"selector,omitempty"`  // tıklanan element (CSS)
	Label     string    `json:"label,omitempty"`     // element text/label
	Depth     int       `json:"depth"`               // BFS derinliği
	Detail    string    `json:"detail,omitempty"`    // ek bilgi
	Timestamp time.Time `json:"timestamp"`
}

// ToJSON serializes the event to a compact JSON string.
func (e DOMEvent) ToJSON() string {
	b, _ := json.Marshal(e)
	return string(b)
}

// EventBus is a simple pub/sub bus for DOM crawl events.
// Multiple subscribers (SSE connections) can listen concurrently.
type EventBus struct {
	mu          sync.Mutex
	subscribers map[string]chan DOMEvent // key = subscriber ID
	recent      []DOMEvent               // of the current scan, for a page that opens late
}

// maxRecentEvents is how many events a page that opens late gets.
const maxRecentEvents = 1000

// Reset forgets the events of the last scan.
func (b *EventBus) Reset() {
	b.mu.Lock()
	b.recent = nil
	b.mu.Unlock()
}

// globalBus is the singleton event bus for the running crawler.
var globalBus = &EventBus{
	subscribers: make(map[string]chan DOMEvent),
}

// GetBus returns the global DOM event bus.
func GetBus() *EventBus {
	return globalBus
}

// Subscribe registers a new listener channel for the given ID.
// Returns the scan's events so far and a channel that receives the next ones
// until Unsubscribe is called.
func (b *EventBus) Subscribe(id string) ([]DOMEvent, <-chan DOMEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := make(chan DOMEvent, 64) // buffered to avoid blocking the crawler
	b.subscribers[id] = ch
	return slices.Clone(b.recent), ch
}

// Unsubscribe removes and closes the listener channel for the given ID.
func (b *EventBus) Unsubscribe(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ch, ok := b.subscribers[id]; ok {
		close(ch)
		delete(b.subscribers, id)
	}
}

// Publish sends an event to all current subscribers (non-blocking).
// If a subscriber's channel is full, the event is dropped for that subscriber.
func (b *EventBus) Publish(ev DOMEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.recent = append(b.recent, ev); len(b.recent) > maxRecentEvents {
		b.recent = b.recent[len(b.recent)-maxRecentEvents:]
	}
	for _, ch := range b.subscribers {
		select {
		case ch <- ev:
		default: // drop if subscriber is not consuming fast enough
		}
	}
}

// emit is a convenience helper used inside DOMCrawler to publish events.
func (c *DOMCrawler) emit(kind EventKind, url, selector, label, detail string, depth int) {
	GetBus().Publish(DOMEvent{
		Kind:      kind,
		URL:       url,
		Selector:  selector,
		Label:     label,
		Depth:     depth,
		Detail:    detail,
		Timestamp: time.Now(),
	})
}
