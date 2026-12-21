//go:build noslog

package internal

import "log/slog"

// Logger is empty under the noslog build tag: the *slog.Logger handed to
// [MakeLogger] is dropped so no lneto type references log/slog.
type Logger struct{}

// MakeLogger discards l under the noslog build tag.
func MakeLogger(l *slog.Logger) Logger { return Logger{} }

// Slog always returns nil under the noslog build tag.
func (Logger) Slog() *slog.Logger { return nil }
