package rtp

import (
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/soypat/lneto"
)

var errClosed = net.ErrClosed

func skipTinyGo(t *testing.T) {
	if runtime.Compiler == "tinygo" {
		t.Skip("tinygo counts allocations differently")
	}
}

// openToyConn readies conn to receive toy format packets. wait is called while NextUnit waits.
func openToyConn(conn *Conn, wait func()) error {
	cfg := toyConfig(2, 32)
	cfg.RWBackoff = func(uint) time.Duration { wait(); return lneto.BackoffFlagGosched }
	if err := conn.Configure(cfg); err != nil {
		return err
	} else if err = conn.Open(0); err != nil {
		return err
	}
	accepted, err := conn.Offer([]byte(toySection))
	if err == nil && !accepted {
		err = errors.New("section not accepted")
	}
	return err
}

func TestConnNextUnit(t *testing.T) {
	expired := time.Unix(1, 0)
	for _, test := range []struct {
		name string
		wait func(conn *Conn) error // Called once NextUnit waits.
		want string
		err  error
	}{
		{name: "unit", want: "10:a", wait: func(conn *Conn) error { return conn.Demux(packet{seq: 1, ts: 10, text: "a."}.appendTo(nil), 0) }},
		{name: "deadline", err: os.ErrDeadlineExceeded, wait: func(conn *Conn) error { return conn.SetReadDeadline(expired) }},
		{name: "abort", err: net.ErrClosed, wait: func(conn *Conn) error { conn.Abort(); return nil }},
		{name: "reopen", err: net.ErrClosed, wait: func(conn *Conn) error { return conn.Open(0) }},
		{name: "bye", want: "10:b", wait: func(conn *Conn) error {
			return errors.Join(conn.Demux(packet{seq: 1, ts: 10, text: "b"}.appendTo(nil), 0), conn.Control().Demux(appendBye(nil, senderA), 0))
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var conn Conn
			waits := 0
			if err := openToyConn(&conn, func() {
				waits++
				if waits > 1 {
					t.Error("still waiting")
					conn.Abort()
				} else if err := test.wait(&conn); err != nil {
					t.Error(err)
				}
			}); err != nil {
				t.Fatal(err)
			}
			unit, err := conn.NextUnit()
			if !errors.Is(err, test.err) {
				t.Errorf("want error %v, got %v", test.err, err)
			} else if err == nil && unitString(unit) != test.want {
				t.Errorf("want %q, got %q", test.want, unitString(unit))
			}
		})
	}
}

func TestConnReadyUnitBeforeDeadline(t *testing.T) {
	var conn Conn
	if err := openToyConn(&conn, func() { t.Error("waited") }); err != nil {
		t.Fatal(err)
	}
	err := conn.Demux(packet{seq: 1, ts: 10, text: "a."}.appendTo(nil), 0)
	err = errors.Join(err, conn.SetReadDeadline(time.Unix(1, 0)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.NextUnit(); err != nil {
		t.Errorf("want unit received before the deadline, got %v", err)
	}
}

func TestConnLifecycle(t *testing.T) {
	var conn Conn
	if err := conn.SetReadDeadline(time.Time{}); err != net.ErrClosed {
		t.Errorf("want zero value closed, got %v", err)
	}
	if _, err := conn.NextUnit(); err != net.ErrClosed {
		t.Errorf("want zero value closed, got %v", err)
	}
	if err := conn.Configure(toyConfig(2, 32)); err != lneto.ErrMissingHALConfig {
		t.Errorf("want backoff required, got %v", err)
	}
	if err := openToyConn(&conn, func() {}); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if err := conn.Open(6000); err != nil {
		t.Fatal(err)
	} else if conn.LocalPort() != 6000 || conn.Control().LocalPort() != 6001 {
		t.Errorf("got ports %d,%d", conn.LocalPort(), conn.Control().LocalPort())
	}
	conn.Abort()
	if err := openToyConn(&conn, conn.Abort); err != nil {
		t.Fatal(err)
	} else if _, err = conn.NextUnit(); err != net.ErrClosed {
		t.Errorf("want deadline of previous stream cleared, got %v", err)
	}
}

// TestConnConcurrent has a stack demux and encapsulate while the user reads.
func TestConnConcurrent(t *testing.T) {
	const numUnits = 200
	var conn Conn
	if err := openToyConn(&conn, func() {}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var buf [64]byte
		control := conn.Control()
		for i := range uint32(numUnits) {
			err := conn.Demux(packet{seq: uint16(i), ts: i, text: "media."}.appendTo(nil), 0)
			err = errors.Join(err, control.Demux(appendSenderReport(nil, senderA, i), 0))
			_, err2 := control.Encapsulate(buf[:], -1, 0)
			if err = errors.Join(err, err2); err != nil {
				t.Error(err)
			}
		}
		if err := control.Demux(appendBye(nil, senderA), 0); err != nil {
			t.Error(err)
		}
	}()
	var units uint32
	for {
		unit, err := conn.NextUnit()
		if err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		units++
		if text := string(unit.Data); text[len(text)-len("media"):] != "media" {
			t.Fatalf("unit overwritten: %q", text)
		}
		conn.Stats()
		conn.SenderTime()
	}
	wg.Wait()
	if stats := conn.Stats(); stats.UnitsReceived != units || stats.UnitsReceived+stats.UnitsDropped != numUnits {
		t.Errorf("read %d units, got %+v", units, stats)
	}
}
