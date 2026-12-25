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
	for _, tt := range []struct {
		step int64 // Nanoseconds the clock advances per reading.
		want int8
	}{
		{step: 100, want: -23},
		{step: 0, want: 0},
		{step: -100, want: 0},
	} {
		var now int64
		clock := func() int64 { now += tt.step; return now }
		var buf [16]int64
		if got := CalculateSystemPrecision(clock, buf[:]); got != tt.want {
			t.Errorf("step %d: got precision %d, want %d", tt.step, got, tt.want)
		}
	}
	// The clock advances, but by less than a nanosecond per reading on average.
	var reads int64
	clock := func() int64 { reads++; return reads / 10 }
	var buf [16]int64
	if got := CalculateSystemPrecision(clock, buf[:]); got != -30 {
		t.Errorf("slow clock: got precision %d, want -30", got)
	}
}
