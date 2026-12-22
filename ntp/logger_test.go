package ntp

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

func TestClientSetLogger(t *testing.T) {
	l, buf, writes := newTestLogger()
	var c Client
	c.SetLogger(l)
	if c.logger.log.Slog() != internal.MakeLogger(l).Slog() {
		t.Error("SetLogger did not store the logger")
	}
	c.logger.debug("client debug")
	wantLogged(t, buf, writes, "client debug")
}
