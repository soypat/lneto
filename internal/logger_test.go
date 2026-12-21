package internal

import (
	"log/slog"
	"testing"
	"unsafe"
)

func TestLogger(t *testing.T) {
	l := slog.Default()
	got := MakeLogger(l).Slog()
	if logEnabled {
		if got != l {
			t.Fatal("Slog did not return the logger passed to MakeLogger")
		}
	} else {
		if got != nil {
			t.Fatal("Slog must return nil under noslog")
		}
		if sz := unsafe.Sizeof(Logger{}); sz != 0 {
			t.Fatalf("Logger must be zero-size under noslog, got %d bytes", sz)
		}
	}
}
