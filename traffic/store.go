package traffic

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"unicode/utf8"
)

// File is where headers and bodies are kept, in the working directory next to
// the database. It holds the scan's cookies and tokens, so it is encrypted
// with a key that exists only in memory: what a crash leaves behind cannot be
// read by anyone. It is emptied at every start and every new scan.
const File = "dorm_traffic.tmp"

// maxFile is the most the file grows to; past it the oldest messages make
// room for new ones.
const maxFile = 512 << 20

// flushAt is how much waits in memory for the next write.
const flushAt = 1 << 20

// MaxBody is the most of one body that is kept.
const MaxBody = 1 << 20

// Message is one side of an exchange.
type Message struct {
	// Line is the request line or the status line.
	Line    string      `json:"line"`
	Headers [][2]string `json:"headers"`
	// Text is the body when it is valid UTF-8, else Base64 has it.
	Text   string `json:"text,omitempty"`
	Base64 []byte `json:"base64,omitempty"`
	// Size is the body's length as far as it was sent or read; Truncated
	// means that only the first MaxBody bytes of it are kept.
	Size      int64 `json:"size"`
	Truncated bool  `json:"truncated,omitempty"`
	// Unfinished means the plugin stopped reading before the body's end.
	Unfinished bool `json:"unfinished,omitempty"`
	// Unpacked means the body came gzipped; the sizes are after unpacking.
	Unpacked bool   `json:"unpacked,omitempty"`
	Error    string `json:"error,omitempty"` // the body broke off
	// Remote and Millis belong to an answer: the address it came from, and
	// the time until the end of its body.
	Remote string `json:"remote,omitempty"`
	Millis int64  `json:"ms,omitempty"`
}

// storedMessage is Message as the file has it: the body apart, as thousands
// of answers share one (a target's 404 page).
type storedMessage struct {
	Message
	Off int64
	N   int
}

// ref is a stored blob. off counts all bytes ever written since the last
// reset; the file is a ring of maxFile bytes.
type ref struct {
	off int64
	n   int
}

type store struct {
	mu   sync.Mutex
	f    *os.File
	bad  bool // the file cannot be used: requests are listed without content
	key  cipher.Block
	end  int64 // offset of the next blob
	size int64
	pend []byte // the last blobs, from end-len(pend) on: not in the file yet
	seen map[[sha256.Size]byte]ref
}

var disk = &store{size: maxFile}

// Discard deletes what a previous run left behind.
func Discard() { _ = os.Remove(File) }

func (s *store) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.end, s.seen, s.key, s.bad, s.pend = 0, nil, nil, false, nil
	if s.f != nil {
		_ = s.f.Truncate(0)
	}
}

// open prepares the file on first use. Caller holds s.mu.
func (s *store) open() bool {
	if s.bad {
		return false
	}
	if s.key != nil {
		return true
	}
	if s.f == nil {
		f, err := os.OpenFile(File, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			s.fail(err)
			return false
		}
		s.f = f
	}
	// A new key per reset: offsets start over, and a key stream must never
	// be used for two contents.
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	s.key, _ = aes.NewCipher(k)
	s.seen = map[[sha256.Size]byte]ref{}
	return true
}

func (s *store) fail(err error) {
	s.bad = true
	fmt.Printf("[!] Proxy page: headers and bodies are not recorded: %v\n", err)
}

// crypt en- or decrypts b, which is at offset off, in place.
func (s *store) crypt(b []byte, off int64) {
	var iv [aes.BlockSize]byte
	binary.BigEndian.PutUint64(iv[8:], uint64(off/aes.BlockSize))
	cipher.NewCTR(s.key, iv[:]).XORKeyStream(b, b)
}

// put stores b. shared looks for an earlier copy first.
func (s *store) put(b []byte, shared bool) ref {
	if len(b) == 0 {
		return ref{}
	}
	var sum [sha256.Size]byte
	if shared {
		sum = sha256.Sum256(b)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.open() {
		return ref{}
	}
	if shared {
		// A copy in the older half of the ring is stored again, so that it
		// does not expire long before the message that points to it.
		if r, ok := s.seen[sum]; ok && r.off >= s.end-s.size/2 {
			return r
		}
	}
	r := ref{off: s.end, n: len(b)}
	s.pend = append(s.pend, b...)
	if odd := len(b) % aes.BlockSize; odd != 0 {
		s.pend = append(s.pend, make([]byte, aes.BlockSize-odd)...)
	}
	s.end = r.off + int64(len(b)+aes.BlockSize-1)/aes.BlockSize*aes.BlockSize
	if int64(len(s.pend)) >= min(flushAt, s.size/4) && !s.flush() {
		return ref{}
	}
	if shared {
		if len(s.seen) >= 100_000 {
			for k, v := range s.seen {
				if v.off < s.end-s.size/2 {
					delete(s.seen, k)
				}
			}
		}
		if len(s.seen) < 200_000 {
			s.seen[sum] = r
		}
	}
	return r
}

// flush writes the pending blobs to the file. One write for many messages:
// a scan sends hundreds of requests a second.
func (s *store) flush() bool {
	off := s.end - int64(len(s.pend))
	s.crypt(s.pend, off)
	at := off % s.size
	first := min(int64(len(s.pend)), s.size-at)
	_, err := s.f.WriteAt(s.pend[:first], at)
	if err == nil && first < int64(len(s.pend)) {
		_, err = s.f.WriteAt(s.pend[first:], 0)
	}
	s.pend = s.pend[:0]
	if err != nil { // disk full
		s.fail(err)
		return false
	}
	return true
}

// get returns a stored blob, or nil when it is gone.
func (s *store) get(r ref) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.n == 0 || s.key == nil || s.f == nil || r.off < s.end-s.size || r.off+int64(r.n) > s.end {
		return nil
	}
	if at := r.off - (s.end - int64(len(s.pend))); at >= 0 {
		return bytes.Clone(s.pend[at : at+int64(r.n)])
	}
	b := make([]byte, r.n)
	at := r.off % s.size
	first := min(int64(r.n), s.size-at)
	if _, err := s.f.ReadAt(b[:first], at); err != nil {
		return nil
	}
	if first < int64(r.n) {
		if _, err := s.f.ReadAt(b[first:], 0); err != nil {
			return nil
		}
	}
	s.crypt(b, r.off)
	return b
}

// putMessage stores m with body.
func (s *store) putMessage(m Message, body []byte) ref {
	if len(body) > MaxBody {
		body, m.Truncated = body[:MaxBody], true
	}
	b := s.put(body, true)
	enc, err := json.Marshal(storedMessage{Message: m, Off: b.off, N: b.n})
	if err != nil {
		return ref{}
	}
	return s.put(enc, false)
}

// message reads a stored message back, or returns nil.
func (s *store) message(r ref) *Message {
	b := s.get(r)
	if b == nil {
		return nil
	}
	var m storedMessage
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	if m.N > 0 {
		body := s.get(ref{m.Off, m.N})
		if body == nil {
			return nil
		}
		// A body cut at MaxBody may end inside a character.
		text := body
		if m.Truncated {
			for i := 0; i < utf8.UTFMax-1 && len(text) > 0 && !utf8.Valid(text[max(0, len(text)-utf8.UTFMax):]); i++ {
				text = text[:len(text)-1]
			}
		}
		if utf8.Valid(text) {
			m.Text = string(text)
		} else {
			m.Base64 = body
		}
	}
	return &m.Message
}
