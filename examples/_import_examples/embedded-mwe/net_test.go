package main

import (
	"testing"
	"time"

	"github.com/soypat/lneto/x/xnet"
)

func TestDHCPNext(t *testing.T) {
	const s = time.Second
	lease := xnet.DHCPResults{TRenewal: 1800, TRebind: 3150, TLease: 3600}
	tests := []struct {
		name     string
		lease    xnet.DHCPResults
		elapsed  time.Duration
		failed   bool // Last renewal or rebind failed.
		wantStep dhcpStep
		wantWait time.Duration
	}{
		{name: "bound", lease: lease, elapsed: 10 * s, wantStep: dhcpRenew, wantWait: 1790 * s},
		{name: "T1", lease: lease, elapsed: 1800 * s, wantStep: dhcpRenew},
		{name: "renew failed", lease: lease, elapsed: 1800 * s, failed: true, wantStep: dhcpRenew, wantWait: 675 * s},
		{name: "renew failed near T2", lease: lease, elapsed: 3100 * s, failed: true, wantStep: dhcpRenew, wantWait: 50 * s},
		{name: "renew failed on short lease", lease: xnet.DHCPResults{TRenewal: 60, TRebind: 105, TLease: 120},
			elapsed: 64 * s, failed: true, wantStep: dhcpRenew, wantWait: 41 * s},
		{name: "T2", lease: lease, elapsed: 3150 * s, wantStep: dhcpRebind},
		{name: "rebind failed", lease: lease, elapsed: 3150 * s, failed: true, wantStep: dhcpRebind, wantWait: 225 * s},
		{name: "rebind failed near expiry", lease: lease, elapsed: 3590 * s, failed: true, wantStep: dhcpRebind, wantWait: 10 * s},
		{name: "expired", lease: lease, elapsed: 3600 * s, wantStep: dhcpRestart},
		{name: "expired after failure", lease: lease, elapsed: 3600 * s, failed: true, wantStep: dhcpRestart},
		{name: "infinite", lease: xnet.DHCPResults{TRenewal: 0x7fff_ffff, TRebind: 0xe000_0000, TLease: 0xffff_ffff},
			elapsed: 3600 * s, wantStep: dhcpKeep},
		{name: "no lease time", wantStep: dhcpKeep},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			step, wait := dhcpNext(&tc.lease, tc.elapsed, tc.failed)
			if step != tc.wantStep || wait != tc.wantWait {
				t.Errorf("got step %d wait %s, want step %d wait %s", step, wait, tc.wantStep, tc.wantWait)
			}
		})
	}
}
