package traffic

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The methods of a raw connection's row.
const (
	MethodTCP = "TCP"
	MethodTLS = "TLS"
)

// maxSteps is the most steps of one conversation that are kept.
const maxSteps = 1000

// Who a step of a conversation is from.
const (
	FromDORM   = "dorm"
	FromTarget = "target"
)

// Talk is what was said on a raw connection, in order. Like a body, it holds
// what the plugin read, not what the target may have sent after that.
type Talk struct {
	Steps []Step `json:"steps"`
	// Truncated means that only the first MaxBody bytes, or maxSteps steps,
	// are kept.
	Truncated bool `json:"truncated,omitempty"`
}

// Step is what one side sent before the other one spoke, or a Note.
type Step struct {
	From   string `json:"from"`
	Millis int64  `json:"ms"` // since the connection was started
	// Text is the content when it is readable, else Base64 has it.
	Text   string `json:"text,omitempty"`
	Base64 []byte `json:"base64,omitempty"`
	// Note is an event without content: the certificate, a read that timed
	// out, the end of the connection.
	Note string `json:"note,omitempty"`
}

// Conn is a raw connection whose content is copied as the plugin writes and
// reads it. Under TLS it wraps the TLS connection, so it sees plain text.
type Conn struct {
	net.Conn
	id    uint64
	start time.Time

	mu       sync.Mutex // reads and writes may come from two goroutines
	steps    []step
	kept     int
	received int64
	cut      bool
	done     bool
}

type step struct {
	from, note string
	ms         int64
	data       []byte
}

// Dial opens a connection with dial and records it for src. The caller gets
// dial's own connection when recording is off.
func Dial(src Source, method, address string, dial func() (net.Conn, error)) (net.Conn, error) {
	start := time.Now()
	address = clip(address, maxListURL)
	id := add(Row{
		Time:   start,
		Plugin: src.Plugin,
		Run:    src.Run,
		Method: method,
		URL:    strings.ToLower(method) + "://" + address,
		Host:   address,
		State:  StateWaiting,
	})
	c, err := dial()
	if id == 0 {
		return c, err
	}
	if err != nil {
		update(id, func(row *Row) {
			row.State, row.Error, row.Millis = StateFailed, clip(err.Error(), maxListURL), time.Since(start).Milliseconds()
		})
		return nil, err
	}
	x := &Conn{Conn: c, id: id, start: start}
	version := ""
	if t, ok := c.(*tls.Conn); ok {
		s := t.ConnectionState()
		version = tls.VersionName(s.Version)
		note := version + ", " + tls.CipherSuiteName(s.CipherSuite)
		if len(s.PeerCertificates) > 0 {
			crt := s.PeerCertificates[0]
			note += fmt.Sprintf(". Certificate: %s, issued by %s, valid until %s",
				crt.Subject, crt.Issuer, crt.NotAfter.UTC().Format(time.DateOnly))
		}
		x.note(FromTarget, clip(note, maxListURL))
	}
	update(id, func(row *Row) { row.State, row.Type = StateReceiving, version })
	return x, nil
}

// Note adds a remark to a recorded connection: what a plugin did on it when
// the content itself is encrypted.
func Note(c net.Conn, text string) {
	if x, ok := c.(*Conn); ok {
		x.note(FromDORM, text)
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.said(FromTarget, p[:n])
	switch {
	case err == nil, errors.Is(err, net.ErrClosed): // closed by the plugin
	case errors.Is(err, io.EOF):
		c.note(FromTarget, "closed the connection")
	case errors.Is(err, os.ErrDeadlineExceeded):
		c.note(FromTarget, "sent nothing more until the plugin's time limit")
	default:
		c.note(FromTarget, clip(err.Error(), maxListURL))
	}
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	// Noted before it is sent: the answer may be read before Write returns.
	c.said(FromDORM, p)
	n, err := c.Conn.Write(p)
	if err != nil && !errors.Is(err, net.ErrClosed) {
		c.note(FromDORM, clip(fmt.Sprintf("could not send all of it: %v", err), maxListURL))
	}
	return n, err
}

// Close closes the connection and puts the conversation in the record.
func (c *Conn) Close() error {
	err := c.Conn.Close()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return err
	}
	c.done = true
	t := Talk{Steps: make([]Step, 0, len(c.steps)), Truncated: c.cut}
	for _, s := range c.steps {
		out := Step{From: s.from, Millis: s.ms, Note: s.note}
		if text, ok := readable(s.data); ok {
			out.Text = text
		} else {
			out.Base64 = s.data
		}
		t.Steps = append(t.Steps, out)
	}
	c.steps = nil
	var r ref
	if enc, e := json.Marshal(t); e == nil {
		r = disk.put(enc, false)
	}
	ms := time.Since(c.start).Milliseconds()
	update(c.id, func(row *Row) {
		row.talk, row.State, row.Size, row.Millis = r, StateDone, c.received, ms
	})
	return err
}

// said appends b to the conversation.
func (c *Conn) said(from string, b []byte) {
	if len(b) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return
	}
	if from == FromTarget {
		c.received += int64(len(b))
	}
	if room := MaxBody - c.kept; len(b) > room {
		b, c.cut = b[:room], true
	}
	if len(b) == 0 {
		return
	}
	last := len(c.steps) - 1
	if last < 0 || c.steps[last].from != from || c.steps[last].note != "" {
		if !c.next(step{from: from}) {
			return
		}
		last++
	}
	c.kept += len(b)
	c.steps[last].data = append(c.steps[last].data, b...)
}

func (c *Conn) note(from, text string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A plugin may poll a silent connection.
	if last := len(c.steps) - 1; c.done || last >= 0 && c.steps[last].note == text {
		return
	}
	c.next(step{from: from, note: text})
}

// next begins a new step. Caller holds c.mu.
func (c *Conn) next(s step) bool {
	if len(c.steps) >= maxSteps {
		c.cut = true
		return false
	}
	s.ms = time.Since(c.start).Milliseconds()
	c.steps = append(c.steps, s)
	return true
}

// readable returns b as text, or false when it is a binary protocol: many of
// those are valid UTF-8 by accident, but not without control characters.
func readable(b []byte) (string, bool) {
	for _, ch := range b {
		if ch < ' ' && ch != '\t' && ch != '\r' && ch != '\n' && ch != 0x1b || ch == 0x7f {
			return "", false
		}
	}
	// The plugin's buffer may have ended inside a character.
	whole := b
	for i := 1; i < utf8.UTFMax && i <= len(b); i++ {
		if tail := b[len(b)-i:]; utf8.RuneStart(tail[0]) {
			if !utf8.FullRune(tail) {
				whole = b[:len(b)-i]
			}
			break
		}
	}
	if len(whole) == 0 && len(b) > 0 || !utf8.Valid(whole) {
		return "", false
	}
	if len(whole) < len(b) {
		return string(whole) + "\uFFFD", true
	}
	return string(b), true
}
