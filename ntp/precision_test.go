package ntp

import (
	"math"
	"math/big"
	"math/rand"
	"testing"
)

// floatPrecision is the floating point formula precisionLog2 replaces.
func floatPrecision(avg int64) int8 {
	return int8(math.Log2(float64(avg) / 1e9))
}

func TestPrecisionLog2(t *testing.T) {
	check := func(avg int64) {
		t.Helper()
		got := precisionLog2(avg)
		// Exact definition: 2^got <= avg/1e9 < 2^(got+1) at or above a
		// second, 2^(got-1) < avg/1e9 <= 2^got below it.
		a, sec := new(big.Int).SetInt64(avg), big.NewInt(1e9)
		lo, hi := new(big.Int), new(big.Int)
		if avg >= 1e9 {
			lo.Lsh(sec, uint(got))
			hi.Lsh(sec, uint(got)+1)
			if a.Cmp(lo) < 0 || a.Cmp(hi) >= 0 {
				t.Fatalf("precisionLog2(%d)=%d, outside [2^%d, 2^%d) seconds", avg, got, got, got+1)
			}
		} else {
			lo.Lsh(a, uint(-got)+1)
			hi.Lsh(a, uint(-got))
			if lo.Cmp(sec) <= 0 || hi.Cmp(sec) > 0 {
				t.Fatalf("precisionLog2(%d)=%d, outside (2^%d, 2^%d] seconds", avg, got, got-1, got)
			}
		}
		// Below a second, the range NTP precisions live in, the result
		// matches the floating point formula exactly. Above it float64
		// rounding can push values just under a power of two onto it.
		if avg < 1e9 {
			if want := floatPrecision(avg); got != want {
				t.Fatalf("precisionLog2(%d)=%d, float formula gives %d", avg, got, want)
			}
		}
	}
	// Every power-of-two boundary around a second, where truncation flips.
	// 1e9 = 1953125<<9, so 1953125<<j are exact boundaries for j<=9.
	for shift := range 63 {
		for _, base := range []int64{1, 1953125, 1_000_000_000} {
			v := base << shift
			if v <= 0 || v>>shift != base || v == math.MaxInt64 {
				continue
			}
			if v > 1 {
				check(v - 1)
			}
			check(v)
			check(v + 1)
		}
	}
	for d := int64(1); d < 1<<16; d++ {
		check(d)
	}
	rng := rand.New(rand.NewSource(1))
	for range 1_000_000 {
		check(max(rng.Int63()>>rng.Intn(63), 1))
	}
	check(math.MaxInt64)
}

func TestCalculateSystemPrecision(t *testing.T) {
	// The clock takes read nanoseconds to read and shows time in steps of tick.
	tests := []struct {
		name       string
		read, tick int64
		want       int8
	}{
		{name: "limited by reading time", read: 100, tick: 1, want: -23},
		{name: "microsecond tick", read: 100, tick: 1_000, want: -19},
		{name: "millisecond tick", read: 100, tick: 1_000_000, want: -9},
		{name: "stopped", read: 0, tick: 1, want: 0},
		{name: "running backwards", read: -100, tick: 1, want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The result must not depend on where in the readings the tick lands.
			for phase := range int64(10) {
				now := tt.tick - phase*tt.read
				clock := func() int64 {
					now += tt.read
					return now / tt.tick * tt.tick
				}
				var buf [4]int64 // As used by xnet.StackAsync.
				if got := CalculateSystemPrecision(clock, buf[:]); got != tt.want {
					t.Fatalf("phase %d: got precision %d, want %d", phase, got, tt.want)
				}
			}
		})
	}
}
