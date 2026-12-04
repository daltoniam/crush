// Package commandpolicy holds operator-selected startup exceptions, independent
// of workspace configuration, hooks, and the child process environment.
package commandpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// Policy is an immutable snapshot. Its zero value grants no exceptions.
// The serialized representation is deliberately not exposed to config loaders.
type Policy struct {
	allowed string
	enabled bool
}

// Enabled reports whether an operator explicitly selected a startup cap.
func (p Policy) Enabled() bool { return p.enabled }

type contextKey struct{}

// WithContext carries a startup snapshot through application initialization.
func WithContext(ctx context.Context, p Policy) context.Context {
	return context.WithValue(ctx, contextKey{}, p)
}

// FromContext returns the startup snapshot, or the default-empty policy.
func FromContext(ctx context.Context) Policy {
	if ctx == nil {
		return Policy{}
	}
	p, _ := ctx.Value(contextKey{}).(Policy)
	return p
}

// DeniedCommands returns a fresh copy of the effective command denylist.
func (p Policy) DeniedCommands() []string {
	denied := make([]string, 0, len(bannedCommands))
	allowed := p.commands()
	for _, command := range bannedCommands {
		if !slices.Contains(allowed, command) {
			denied = append(denied, command)
		}
	}
	return denied
}

func (p Policy) commands() []string {
	var commands []string
	_ = json.Unmarshal([]byte(p.allowed), &commands)
	return commands
}

// Load reads a strict, root-owned startup file. The entire directory chain must
// also be root-owned and not writable by group or others. Projected-volume
// symlinks are resolved once; only the checked resolved path is opened.
// The operator must mount it outside all agent-writable filesystems and run
// Crush unprivileged; these checks are defense in depth, not a process sandbox.
func Load(path string) (Policy, error) {
	if !filepath.IsAbs(path) {
		return Policy{}, fmt.Errorf("command policy path must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return Policy{}, fmt.Errorf("command policy: %w", err)
	}
	path = resolved
	for current := filepath.Clean(path); ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return Policy{}, fmt.Errorf("command policy: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 || !rootOwned(info) {
			return Policy{}, fmt.Errorf("command policy: %s must be root-owned, non-symlink and not group/world writable", current)
		}
		if current == filepath.Clean(path) && !info.Mode().IsRegular() {
			return Policy{}, fmt.Errorf("command policy must be a regular file")
		}
		if filepath.Dir(current) == current {
			break
		}
	}
	file, err := os.Open(path)
	if err != nil {
		return Policy{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 65537))
	if err != nil {
		return Policy{}, err
	}
	if len(data) > 65536 {
		return Policy{}, fmt.Errorf("command policy exceeds 64 KiB")
	}
	return Parse(bytes.NewReader(data))
}

// Parse validates policy supplied by a trusted in-process operator integration.
// Never feed this from workspace configuration, hooks, or child environment.
func Parse(r io.Reader) (Policy, error) {
	dec := json.NewDecoder(r)
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return Policy{}, fmt.Errorf("command policy must be a JSON object")
	}
	var allowed []string
	seen := false
	for dec.More() {
		key, err := dec.Token()
		if err != nil || key != "allowed_commands" || seen {
			return Policy{}, fmt.Errorf("command policy: unknown or duplicate field %v", key)
		}
		seen = true
		if err := dec.Decode(&allowed); err != nil || allowed == nil {
			return Policy{}, fmt.Errorf("command policy allowed_commands must be an array of exact command names")
		}
	}
	if _, err := dec.Token(); err != nil {
		return Policy{}, fmt.Errorf("command policy: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return Policy{}, fmt.Errorf("command policy: trailing or oversized input")
	}
	for i, command := range allowed {
		if !slices.Contains(bannedCommands, command) || slices.Contains(allowed[:i], command) {
			return Policy{}, fmt.Errorf("command policy: unknown or duplicate exact executable %q", command)
		}
	}
	data, _ := json.Marshal(allowed)
	return Policy{allowed: string(data), enabled: true}, nil
}
