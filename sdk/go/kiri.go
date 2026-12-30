// Package kiri provides a zero-dependency Go SDK for Kiri plugins speaking
// Kiri's newline-delimited JSON protocol over stdin/stdout.
//
// Documentation: https://developer.runkiri.com/plugins/wasm-sdk/
package kiri

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// Job is a single work item delivered by Kiri's daemon to a plugin.
type Job struct {
	ID        string         `json:"job"`
	Kind      string         `json:"kind"`
	Page      string         `json:"page,omitempty"`
	Tab       string         `json:"tab,omitempty"`
	Fact      string         `json:"fact,omitempty"`
	Column    string         `json:"column,omitempty"`
	List      string         `json:"list,omitempty"`
	Action    string         `json:"action,omitempty"`
	Name      string         `json:"name,omitempty"`
	Hook      string         `json:"hook,omitempty"`
	TargetRef string         `json:"ref,omitempty"`
	Event     string         `json:"event,omitempty"`
	Target    any            `json:"target,omitempty"`
	Rows      []any          `json:"rows,omitempty"`
	Values    map[string]any `json:"values,omitempty"`
	Args      []string       `json:"args,omitempty"`
	Settings  map[string]any `json:"settings,omitempty"`
	Data      any            `json:"data,omitempty"`
	Lang      string         `json:"lang,omitempty"`
}

// RefusedError is returned when Kiri's daemon refuses a host call because the
// required permission was not declared in kiri-plugin.toml.
type RefusedError struct {
	Reason string
}

func (e *RefusedError) Error() string { return "refused by Kiri: " + e.Reason }

// Host lets a plugin invoke Kiri's permission-gated daemon host calls.
type Host struct {
	mu     sync.Mutex
	in     *bufio.Scanner
	out    *bufio.Writer
	seq    uint64
	queued []Job
}

// NewHost creates a Host bound to r (stdin) and w (stdout).
func NewHost(r io.Reader, w io.Writer) *Host {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	return &Host{in: sc, out: bufio.NewWriter(w)}
}

func (h *Host) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if _, err := h.out.Write(append(b, '\n')); err != nil {
		return err
	}
	return h.out.Flush()
}

// Call invokes any Kiri host operation by wire name and arguments.
func (h *Host) Call(op string, args any) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	cid := fmt.Sprintf("c%d", h.seq)
	if args == nil {
		args = map[string]any{}
	}
	if err := h.send(map[string]any{"call": cid, "op": op, "args": args}); err != nil {
		return nil, err
	}
	for h.in.Scan() {
		raw := h.in.Bytes()
		var msg map[string]any
		if err := json.Unmarshal(raw, &msg); err != nil {
			continue
		}
		if msg["call"] == cid {
			if why, ok := msg["refused"].(string); ok {
				return nil, &RefusedError{Reason: why}
			}
			if errStr, ok := msg["error"].(string); ok {
				return nil, errors.New(errStr)
			}
			return msg["result"], nil
		}
		if _, isJob := msg["job"].(string); isJob {
			var j Job
			if json.Unmarshal(raw, &j) == nil {
				h.queued = append(h.queued, j)
			}
		}
	}
	if err := h.in.Err(); err != nil {
		return nil, err
	}
	return nil, io.EOF
}

// Typed host call helpers.
func (h *Host) SetStatus(text, tone string, lines, buttons any) error {
	_, err := h.Call("status.set", map[string]any{"text": text, "tone": tone, "lines": lines, "buttons": buttons})
	return err
}
func (h *Host) ClearStatus() error                       { _, err := h.Call("status.set", nil); return err }
func (h *Host) SetCounts(counts map[string]int) error    { _, err := h.Call("counts.set", counts); return err }
func (h *Host) Notify(text, tone string, button any) error {
	_, err := h.Call("notify", map[string]any{"text": text, "tone": tone, "button": button})
	return err
}
func (h *Host) Refresh(place, id string) error {
	_, err := h.Call("refresh", map[string]any{"place": place, "id": id})
	return err
}
func (h *Host) ContainersList() (any, error) { return h.Call("containers.list", map[string]any{}) }
func (h *Host) ContainersAct(id, action string) (any, error) {
	return h.Call("containers.act", map[string]any{"id": id, "do": action})
}
func (h *Host) ContainerHTTP(id string, port int, method, path string, headers map[string]string, body string) (any, error) {
	return h.Call("container.http", map[string]any{
		"id": id, "port": port, "method": method, "path": path, "headers": headers, "body": body,
	})
}
func (h *Host) ImagesList() (any, error)   { return h.Call("images.list", map[string]any{}) }
func (h *Host) VolumesList() (any, error)  { return h.Call("volumes.list", map[string]any{}) }
func (h *Host) NetworksList() (any, error) { return h.Call("networks.list", map[string]any{}) }
func (h *Host) HTTPFetch(method, url string, headers map[string]string, body string) (any, error) {
	return h.Call("http.fetch", map[string]any{"method": method, "url": url, "headers": headers, "body": body})
}
func (h *Host) StoreGet(key string) (any, error) {
	return h.Call("store.get", map[string]any{"key": key})
}
func (h *Host) StoreSet(key string, val any) error {
	_, err := h.Call("store.set", map[string]any{"key": key, "value": val})
	return err
}
func (h *Host) SettingsGet() (any, error) { return h.Call("settings.get", map[string]any{}) }
func (h *Host) Log(text string) error     { _, err := h.Call("log", map[string]any{"text": text}); return err }

// Handler processes one Kiri Job and returns a JSON-serializable result object.
type Handler func(job Job, host *Host) (any, error)

// Run reads Kiri jobs from stdin and writes replies to stdout until EOF.
func Run(fn Handler) error {
	return RunIO(os.Stdin, os.Stdout, fn)
}

// RunIO runs the plugin loop over custom streams (useful for unit tests).
func RunIO(r io.Reader, w io.Writer, fn Handler) error {
	h := NewHost(r, w)
	dispatch := func(job Job) error {
		if job.Kind == "hello" {
			return h.send(map[string]any{"job": job.ID, "result": map[string]any{}})
		}
		res, err := fn(job, h)
		if err != nil {
			return h.send(map[string]any{"job": job.ID, "error": err.Error()})
		}
		if res == nil {
			res = map[string]any{}
		}
		return h.send(map[string]any{"job": job.ID, "result": res})
	}
	for {
		for len(h.queued) > 0 {
			j := h.queued[0]
			h.queued = h.queued[1:]
			if err := dispatch(j); err != nil {
				return err
			}
		}
		if !h.in.Scan() {
			return h.in.Err()
		}
		var job Job
		if err := json.Unmarshal(h.in.Bytes(), &job); err != nil || job.ID == "" {
			continue
		}
		if err := dispatch(job); err != nil {
			return err
		}
	}
}

// UI block & response helpers.
func Heading(title, sub string) map[string]any { return map[string]any{"h": title, "sub": sub} }
func Text(body string) map[string]any          { return map[string]any{"text": body} }
func Modal(title, sub string, blocks []any) map[string]any {
	return map[string]any{"modal": map[string]any{"title": title, "sub": sub, "blocks": blocks}}
}
func Toast(text, tone string, refresh bool) map[string]any {
	return map[string]any{"toast": map[string]any{"text": text, "tone": tone}, "refresh": refresh}
}
func Allow() map[string]any              { return map[string]any{"answer": "allow"} }
func Warn(reason string) map[string]any  { return map[string]any{"answer": "warn", "reason": reason} }
func Block(reason string) map[string]any { return map[string]any{"answer": "block", "reason": reason} }
