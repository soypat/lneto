package tlsauto

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/tlsraw"
	"github.com/soypat/lneto/internal"
)

// handlerOp is one HandlerClient lifecycle operation.
type handlerOp uint8

const (
	hopConfigure handlerOp = iota + 1
	hopOpen                // Into a dst of exactly MinSendBuffer.
	hopOpenShort           // Into a dst one byte short of MinSendBuffer.
	hopRecvBad             // An application data record before any key.
	hopSend
	hopSeal
	hopClose
	hopReset
)

func (op handlerOp) String() string {
	return [...]string{hopConfigure: "Configure", hopOpen: "Open", hopOpenShort: "OpenShort", hopRecvBad: "RecvBad",
		hopSend: "Send", hopSeal: "Seal", hopClose: "Close", hopReset: "Reset"}[op]
}

type handlerStep struct {
	op      handlerOp
	wantErr error
	wantOut bool // The operation writes bytes into dst.
}

// TestHandlerClientLifecycle drives a HandlerClient through sequences of operations from its
// zero value. Each operation must be refused outside the states it is valid in, a failure or
// Close must wipe every secret at once, an owed alert goes out once through Send, and only
// Reset makes the handler usable again.
func TestHandlerClientLifecycle(t *testing.T) {
	const unexpected = tlsraw.AlertUnexpectedMessage
	type s = handlerStep
	tests := []struct {
		name  string
		steps []handlerStep
	}{
		{name: "open before configure", steps: []s{{hopOpen, lneto.ErrBadState, false}}},
		{name: "reset before configure", steps: []s{{hopReset, nil, false}, {hopOpen, lneto.ErrBadState, false}}},
		{name: "configure then open", steps: []s{{hopConfigure, nil, false}, {hopOpen, nil, true}}},
		{name: "reconfigure zeroed", steps: []s{{hopConfigure, nil, false}, {hopConfigure, nil, false}, {hopOpen, nil, true}}},
		{name: "short open changes nothing", steps: []s{{hopConfigure, nil, false}, {hopOpenShort, lneto.ErrShortBuffer, false}, {hopOpen, nil, true}}},
		{name: "open twice", steps: []s{{hopConfigure, nil, false}, {hopOpen, nil, true}, {hopOpen, lneto.ErrBadState, false}}},
		{name: "recv before open", steps: []s{{hopConfigure, nil, false}, {hopRecvBad, lneto.ErrBadState, false}}},
		{name: "send before open", steps: []s{{hopConfigure, nil, false}, {hopSend, lneto.ErrBadState, false}}},
		{name: "close before open", steps: []s{{hopConfigure, nil, false}, {hopClose, lneto.ErrBadState, false}}},
		{name: "nothing owed", steps: []s{{hopConfigure, nil, false}, {hopOpen, nil, true}, {hopSend, nil, false}}},
		{name: "seal mid-handshake", steps: []s{{hopConfigure, nil, false}, {hopOpen, nil, true}, {hopSeal, lneto.ErrBadState, false}}},
		{name: "configure mid-handshake", steps: []s{{hopConfigure, nil, false}, {hopOpen, nil, true}, {hopConfigure, lneto.ErrBadState, false}}},
		{name: "failed until reset", steps: []s{
			{hopConfigure, nil, false}, {hopOpen, nil, true}, {hopRecvBad, unexpected, false},
			{hopRecvBad, lneto.ErrBadState, false}, {hopSeal, lneto.ErrBadState, false}, {hopOpen, lneto.ErrBadState, false},
			{hopConfigure, lneto.ErrBadState, false}, {hopClose, lneto.ErrBadState, false},
			{hopSend, unexpected, true}, {hopSend, unexpected, false}, // The alert goes out once.
			{hopReset, nil, false}, {hopOpen, nil, true}, {hopSend, nil, false},
		}},
		{name: "reset drops owed alert", steps: []s{
			{hopConfigure, nil, false}, {hopOpen, nil, true}, {hopRecvBad, unexpected, false},
			{hopReset, nil, false}, {hopSend, lneto.ErrBadState, false}, {hopOpen, nil, true}, {hopSend, nil, false},
		}},
		// Closing mid-handshake owes the peer nothing: there is no connection to close yet.
		{name: "close mid-handshake", steps: []s{
			{hopConfigure, nil, false}, {hopOpen, nil, true}, {hopClose, nil, false}, {hopSend, nil, false},
			{hopRecvBad, lneto.ErrBadState, false}, {hopOpen, lneto.ErrBadState, false}, {hopClose, lneto.ErrBadState, false},
			{hopReset, nil, false}, {hopOpen, nil, true},
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := runHandlerSteps(test.steps); err != nil {
				t.Error(err)
			}
		})
	}
}

// runHandlerSteps drives a HandlerClient from its zero value through steps. It returns what an
// operation got wrong: its error, whether it wrote, what ErrReason reports, or a secret it left.
func runHandlerSteps(steps []handlerStep) error {
	cfg, res := testConfig(nil), testResources()
	var h HandlerClient
	buf := make([]byte, tlsraw.MaxRecord)
	bad := []byte{byte(tlsraw.ContentTypeApplicationData), 3, 3, 0, 1, 0}
	for i, step := range steps {
		var n int
		var err error
		switch step.op {
		case hopConfigure:
			err = h.Configure(&cfg, res)
		case hopOpen:
			n, err = h.Open(buf[:h.MinSendBuffer()])
		case hopOpenShort:
			n, err = h.Open(buf[:h.MinSendBuffer()-1])
		case hopRecvBad:
			n, _, err = h.Recv(bytes.Clone(bad))
		case hopSend:
			n, err = h.Send(buf)
		case hopSeal:
			n, _, err = h.Seal(buf, []byte("ping"))
		case hopClose:
			err = h.Close()
		case hopReset:
			h.Reset()
		}
		if err != step.wantErr || (n > 0) != step.wantOut {
			return fmt.Errorf("step %d %v: want error %v, output %v; got %v, %d bytes", i, step.op, step.wantErr, step.wantOut, err, n)
		}
		failed := err != nil && err != lneto.ErrBadState && err != lneto.ErrShortBuffer
		if alert, side, rerr := h.ErrReason(); failed && step.op != hopSend && (rerr != err || alert != err || side != SideSent) {
			return fmt.Errorf("step %d %v: ErrReason %v %v %v after %v", i, step.op, alert, side, rerr, err)
		}
		ended := failed || step.op == hopClose || step.op == hopReset || step.op == hopOpenShort
		if ended && (keyed(res) || sealing(res) || !internal.IsZeroed(res.HandshakeBuf...)) {
			return fmt.Errorf("step %d %v: secrets survived", i, step.op)
		}
	}
	return nil
}

// sealing reports whether an AEAD instance of res still holds a key.
func sealing(res ConnResources) bool {
	for _, s := range res.Suites {
		for _, a := range s.AEAD {
			if a.(*testGCM).aead != nil {
				return true
			}
		}
	}
	return false
}
