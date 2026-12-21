//go:build !noslog

package internal

import "log/slog"

// Logger holds the optional *slog.Logger of a lneto type. Under the noslog
// build tag it is an empty struct, so lneto types carry no reference to
// log/slog and TinyGo need not link slog's types and methods (and with them
// fmt, float and time formatting) into the binary.
type Logger struct {
	log *slog.Logger
}

// MakeLogger returns a Logger that logs to l. A nil l disables logging.
func MakeLogger(l *slog.Logger) Logger { return Logger{log: l} }

// Slog returns the *slog.Logger passed to [MakeLogger]; always nil under noslog.
func (l Logger) Slog() *slog.Logger { return l.log }
