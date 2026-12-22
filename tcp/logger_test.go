package tcp

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/soypat/lneto/internal"
)

// newTestLogger returns a logger that writes every level to buf. writes reports
// whether lneto's logging reaches it: not under the noslog tag, which drops the
// logger, nor under debugheaplog, which prints directly.
func newTestLogger() (l *slog.Logger, buf *bytes.Buffer, writes bool) {
	buf = new(bytes.Buffer)
	l = slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: internal.LevelTrace}))
	internal.LogAttrs(internal.MakeLogger(l).Slog(), slog.LevelError, "probe")
	writes = buf.Len() > 0
	buf.Reset()
	return l, buf, writes
}

// wantLogged fails the test if a message is missing from buf.
func wantLogged(t *testing.T, buf *bytes.Buffer, writes bool, msgs ...string) {
	t.Helper()
	for _, msg := range msgs {
		if writes && !strings.Contains(buf.String(), msg) {
			t.Errorf("%q was not logged", msg)
		}
	}
}

func TestSetLoggers(t *testing.T) {
	l, buf, writes := newTestLogger()
	want := internal.MakeLogger(l).Slog() // Nil under the noslog tag.

	var tcb ControlBlock
	tcb.SetLogger(l)
	if tcb.logger.log.Slog() != want {
		t.Error("ControlBlock.SetLogger did not store the logger")
	}
	tcb.logger.warn("control block warn")
	wantLogged(t, buf, writes, "control block warn")

	var h Handler
	h.SetLoggers(l, l)
	if h.logger.log.Slog() != want || h.scb.logger.log.Slog() != want {
		t.Error("Handler.SetLoggers did not store both loggers")
	}

	var listener Listener
	listener.SetLogger(l)
	if listener.logger.log.Slog() != want {
		t.Error("Listener.SetLogger did not store the logger")
	}
}
