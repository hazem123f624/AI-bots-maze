package events

// window remembers the most recent keys in a fixed amount of memory. It is not
// safe for concurrent use; the engine guards it.
type window struct {
	ring  []string
	next  int
	index map[string]int // key -> position in ring
}

func newWindow(size int) *window {
	return &window{ring: make([]string, size), index: make(map[string]int, size)}
}

func (w *window) has(key string) bool {
	_, ok := w.index[key]
	return ok
}

// add records key, evicting the oldest entry once the window is full.
func (w *window) add(key string) {
	if old := w.ring[w.next]; old != "" {
		// A forgotten and re-added key lives at a newer position: keep it.
		if pos, ok := w.index[old]; ok && pos == w.next {
			delete(w.index, old)
		}
	}
	w.ring[w.next] = key
	w.index[key] = w.next
	w.next = (w.next + 1) % len(w.ring)
}

func (w *window) forget(key string) {
	delete(w.index, key)
}
