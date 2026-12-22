package internet

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/soypat/lneto"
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

// A dropped packet is logged only when the logger is enabled at that level.
func TestDropsAreLogged(t *testing.T) {
	l, buf, writes := newTestLogger()

	var eth StackEthernet
	mac := [6]byte{0x02, 0, 0, 0, 0, 0x01}
	if err := eth.Reset6(mac, [6]byte{}, 1500, 1); err != nil {
		t.Fatal(err)
	}
	eth.handlers.logger.log = internal.MakeLogger(l)
	frame := make([]byte, 60)
	copy(frame, []byte{0x02, 0, 0, 0, 0, 0x99}) // Unicast to another station.
	frame[12], frame[13] = 0x08, 0x00           // IPv4.
	if err := eth.Demux(frame, 0); err != lneto.ErrPacketDrop {
		t.Errorf("ethernet: got %v, want packet drop", err)
	}

	var ip6 StackIPv6
	if err := ip6.Reset(new(lneto.Validator), 1); err != nil {
		t.Fatal(err)
	}
	ip6.SetLogger(l)
	packet := make([]byte, 40)
	packet[0] = 6 << 4 // Version.
	packet[6] = 253    // Next header: a protocol with no handler, RFC 3692.
	packet[7] = 64     // Hop limit.
	if err := ip6.demux6(packet, 0); err != lneto.ErrPacketDrop {
		t.Errorf("ipv6: got %v, want packet drop", err)
	}
	wantLogged(t, buf, writes, "LinkStack:drop-packet", "ip6:demux.drop")
}
