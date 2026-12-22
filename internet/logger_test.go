package internet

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

func TestLoggerLevels(t *testing.T) {
	l, buf, writes := newTestLogger()
	lg := logger{log: internal.MakeLogger(l)}
	lg.error("at error")
	lg.info("at info")
	lg.warn("at warn")
	lg.debug("at debug")
	lg.trace("at trace")
	wantLogged(t, buf, writes, "at error", "at info", "at warn", "at debug", "at trace")
}

func TestStackSetLogger(t *testing.T) {
	l, _, _ := newTestLogger()
	want := internal.MakeLogger(l).Slog() // Nil under the noslog tag.
	var ip4 StackIPv4
	ip4.SetLogger(l)
	if ip4.handlers.log.Slog() != want {
		t.Error("StackIPv4.SetLogger did not store the logger")
	}
	var ip6 StackIPv6
	ip6.SetLogger(l)
	if ip6.handlers.log.Slog() != want {
		t.Error("StackIPv6.SetLogger did not store the logger")
	}
}
