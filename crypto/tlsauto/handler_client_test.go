package tlsauto

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/tlsraw"
	"github.com/soypat/lneto/internal"
)

// handlerStage is where in the server's records a testRecord goes.
type handlerStage uint8

const (
	beforeHello  handlerStage = iota + 1 // Before the ServerHello.
	beforeFlight                         // After the ServerHello, before the encrypted flight.
	inFlight                             // After the encrypted flight's first record.
	afterFlight                          // After the server's flight, sealed with its application key.
	afterClient                          // After the client's flight, before the post-handshake messages.
)

// testRecord is a record the server sends that no handshake step makes.
type testRecord struct {
	at      handlerStage
	ct      tlsraw.ContentType // Inner content type when sealed.
	content []byte
	seal    bool // Sealed with the server's write key of the moment.
	length  int  // Length the header claims in place of the record's, when non-zero.
}

// handlerTest runs a clientTest through HandlerClient and the records it reads and writes.
type handlerTest struct {
	clientTest
	split    int          // Most handshake bytes per server record; 0 for one record per flight.
	inject   []testRecord // Records the server sends besides its handshake.
	received bool         // The client fails on the server's alert, owing it none.
}

// TestHandlerClientHandshake runs every TestClientHandshake row through HandlerClient's records,
// whole and a byte per record. A byte per record ends every message its record, so rows that
// leave bytes pending behind a message run whole only.
func TestHandlerClientHandshake(t *testing.T) {
	tests, scfg := clientTests(t)
	for _, ct := range tests {
		for _, split := range []int{0, 1} {
			if split != 0 && ct.pending != 0 {
				continue
			}
			test := handlerTest{clientTest: ct, split: split}
			t.Run(fmt.Sprintf("%s/split=%d", ct.name, split), func(t *testing.T) {
				if err := test.run(&scfg); err != test.wantErr {
					t.Errorf("want error %v, got %v", test.wantErr, err)
				}
			})
		}
	}
}

// TestHandlerClient breaks the records a server sends, RFC 8446 5, rather than its messages.
func TestHandlerClient(t *testing.T) {
	const (
		hs    = tlsraw.ContentTypeHandshake
		ccs   = tlsraw.ContentTypeChangeCipherSpec
		alert = tlsraw.ContentTypeAlert
		app   = tlsraw.ContentTypeApplicationData
		nst   = tlsraw.HandshakeTypeNewSessionTicket
		ku    = tlsraw.HandshakeTypeKeyUpdate
	)
	scred := newTestCred(t, 's')
	maxRecord := func(cfg *Config, _ *ConnResources) { cfg.MaxRecord = 512 }
	bigLeaf := func(cfg *Config) { // A server flight past 512 bytes.
		cfg.Credential = &testCred{cert: append(bytes.Clone(scred.cert), make([]byte, 600)...), key: scred.key}
	}
	bigTicket := rawMsg(nst, make([]byte, 5000)...) // Past HandshakeBuf.
	// padLeaf has the server send its leaf padded by pad bytes.
	padLeaf := func(pad int) func(*Config) {
		return func(cfg *Config) {
			cfg.Credential = &testCred{cert: append(bytes.Clone(scred.cert), make([]byte, pad)...), key: scred.key}
		}
	}
	// fillPad pads the leaf so the Certificate message, held until CertificateVerify, and the
	// CertificateVerify fill HandshakeBuf: header, context, list length, one entry of length, leaf
	// and empty extensions, then header, scheme and an Ed25519 signature.
	fillPad := len(testResources().HandshakeBuf) - (tlsraw.SizeHeaderHandshake + 1 + 3 + 3 + len(scred.cert) + 2) -
		(tlsraw.SizeHeaderHandshake + 2 + 2 + 64)
	tests := []handlerTest{
		{split: 7},
		{split: 300},
		// RFC 8446 5: a ChangeCipherSpec of 0x01 is dropped between the ClientHello and the server Finished.
		{clientTest: clientTest{name: "CCS before ServerHello"}, inject: []testRecord{{at: beforeHello, ct: ccs, content: []byte{1}}}},
		{clientTest: clientTest{name: "CCS before flight"}, inject: []testRecord{{at: beforeFlight, ct: ccs, content: []byte{1}}}},
		{clientTest: clientTest{name: "CCS twice"}, inject: []testRecord{
			{at: beforeHello, ct: ccs, content: []byte{1}}, {at: beforeFlight, ct: ccs, content: []byte{1}},
		}},
		{clientTest: clientTest{name: "CCS value", wantErr: tlsraw.AlertUnexpectedMessage},
			inject: []testRecord{{at: beforeFlight, ct: ccs, content: []byte{2}}}},
		{clientTest: clientTest{name: "CCS long", wantErr: tlsraw.AlertUnexpectedMessage},
			inject: []testRecord{{at: beforeFlight, ct: ccs, content: []byte{1, 1}}}},
		{clientTest: clientTest{name: "CCS sealed", wantErr: tlsraw.AlertUnexpectedMessage},
			inject: []testRecord{{at: beforeFlight, ct: ccs, content: []byte{1}, seal: true}}},
		{clientTest: clientTest{name: "CCS after server Finished", wantErr: tlsraw.AlertUnexpectedMessage},
			inject: []testRecord{{at: afterFlight, ct: ccs, content: []byte{1}}}},
		// RFC 8446 5.1: no record of another type while a handshake message is partial.
		{clientTest: clientTest{name: "CCS inside message", wantErr: tlsraw.AlertUnexpectedMessage}, split: 7,
			inject: []testRecord{{at: inFlight, ct: ccs, content: []byte{1}}}},
		{clientTest: clientTest{name: "alert inside message", wantErr: tlsraw.AlertUnexpectedMessage}, split: 7,
			inject: []testRecord{{at: inFlight, ct: alert, content: []byte{2, 40}, seal: true}}},
		// Content types per stage.
		{clientTest: clientTest{name: "plaintext handshake after ServerHello", wantErr: tlsraw.AlertUnexpectedMessage},
			inject: []testRecord{{at: beforeFlight, ct: hs, content: rawMsg(tlsraw.HandshakeTypeEncryptedExtensions, 0, 0)}}},
		{clientTest: clientTest{name: "plaintext application data", wantErr: tlsraw.AlertUnexpectedMessage},
			inject: []testRecord{{at: beforeHello, ct: app, content: []byte("x")}}},
		{clientTest: clientTest{name: "application data before Finished", wantErr: tlsraw.AlertUnexpectedMessage},
			inject: []testRecord{{at: beforeFlight, ct: app, content: []byte("x"), seal: true}}},
		{clientTest: clientTest{name: "unknown content type", wantErr: tlsraw.AlertUnexpectedMessage},
			inject: []testRecord{{at: beforeHello, ct: 99, content: []byte{1}}}},
		{clientTest: clientTest{name: "plaintext alert after keys", wantErr: tlsraw.AlertUnexpectedMessage},
			inject: []testRecord{{at: beforeFlight, ct: alert, content: []byte{2, 40}}}},
		// RFC 8446 5.1: zero-length handshake records are forbidden, application data ones are not.
		{clientTest: clientTest{name: "empty handshake record", wantErr: tlsraw.AlertUnexpectedMessage},
			inject: []testRecord{{at: beforeHello, ct: hs}}},
		{clientTest: clientTest{name: "empty sealed handshake record", wantErr: tlsraw.AlertUnexpectedMessage},
			inject: []testRecord{{at: beforeFlight, ct: hs, seal: true}}},
		{clientTest: clientTest{name: "empty application data"}, inject: []testRecord{{at: afterClient, ct: app, seal: true}}},
		// Application data from the server's Finished on: 0.5-RTT data before the client's flight.
		{clientTest: clientTest{name: "0.5-RTT data"}, inject: []testRecord{{at: afterFlight, ct: app, content: []byte("early"), seal: true}}},
		// Record limits, RFC 8446 5.1 and 5.2: refused from the header when it can be.
		{clientTest: clientTest{name: "application data at limit"},
			inject: []testRecord{{at: afterClient, ct: app, content: make([]byte, tlsraw.MaxPlaintext), seal: true}}},
		{clientTest: clientTest{name: "plaintext past limit", wantErr: tlsraw.AlertRecordOverflow},
			inject: []testRecord{{at: beforeHello, ct: hs, content: make([]byte, tlsraw.MaxPlaintext+1)}}},
		{clientTest: clientTest{name: "length past MaxCiphertext", wantErr: tlsraw.AlertRecordOverflow},
			inject: []testRecord{{at: beforeHello, ct: hs, length: tlsraw.MaxCiphertext + 1}}},
		{clientTest: clientTest{name: "MaxRecord", client: maxRecord}, split: 500,
			inject: []testRecord{{at: afterClient, ct: app, content: make([]byte, 512), seal: true}}},
		{clientTest: clientTest{name: "past MaxRecord", client: maxRecord, wantErr: tlsraw.AlertRecordOverflow}, split: 500,
			inject: []testRecord{{at: afterClient, ct: app, content: make([]byte, 513), seal: true}}},
		{clientTest: clientTest{name: "flight past MaxRecord", client: maxRecord, server: bigLeaf, wantErr: tlsraw.AlertRecordOverflow}},
		{clientTest: clientTest{name: "flight split under MaxRecord", client: maxRecord, server: bigLeaf}, split: 500},
		// Alerts, RFC 8446 6: one per record, two bytes, never answered.
		{clientTest: clientTest{name: "server alert", wantErr: tlsraw.AlertHandshakeFailure}, received: true,
			inject: []testRecord{{at: beforeHello, ct: alert, content: []byte{2, byte(tlsraw.AlertHandshakeFailure)}}}},
		{clientTest: clientTest{name: "sealed server alert", wantErr: tlsraw.AlertIllegalParameter}, received: true,
			inject: []testRecord{{at: beforeFlight, ct: alert, content: []byte{2, byte(tlsraw.AlertIllegalParameter)}, seal: true}}},
		{clientTest: clientTest{name: "close_notify mid handshake", wantErr: tlsraw.AlertCloseNotify}, received: true,
			inject: []testRecord{{at: beforeFlight, ct: alert, content: []byte{1, 0}, seal: true}}},
		{clientTest: clientTest{name: "alert after client flight", wantErr: tlsraw.AlertInternalError}, received: true,
			inject: []testRecord{{at: afterClient, ct: alert, content: []byte{2, byte(tlsraw.AlertInternalError)}, seal: true}}},
		{clientTest: clientTest{name: "alert long", wantErr: tlsraw.AlertDecodeError},
			inject: []testRecord{{at: beforeHello, ct: alert, content: []byte{2, 40, 0}}}},
		{clientTest: clientTest{name: "alert short", wantErr: tlsraw.AlertDecodeError},
			inject: []testRecord{{at: beforeHello, ct: alert, content: []byte{2}}}},
		// Post-handshake messages past HandshakeBuf, RFC 8446 4.6.
		{clientTest: clientTest{name: "big NewSessionTicket", post: bigTicket}},
		{clientTest: clientTest{name: "big NewSessionTicket before client Finished", post: bigTicket, postEarly: true}},
		{clientTest: clientTest{name: "big NewSessionTicket then KeyUpdate", post: slices.Concat(bigTicket, rawMsg(ku, 1))}, split: 1000},
		{clientTest: clientTest{name: "post-handshake byte at a time", post: slices.Concat(rawMsg(nst, 9), bigTicket, rawMsg(ku, 1))}, split: 1},
		{clientTest: clientTest{name: "KeyUpdate split 3+2", post: rawMsg(ku, 1)}, split: 3},
		{clientTest: clientTest{name: "big KeyUpdate", post: rawMsg(ku, make([]byte, 5000)...), wantErr: tlsraw.AlertUnexpectedMessage}},
		// The Certificate is read in place, held while the CertificateVerify fills the buffer behind it.
		{clientTest: clientTest{name: "Certificate and CertificateVerify fill HandshakeBuf", server: padLeaf(fillPad)}},
		{clientTest: clientTest{name: "Certificate and CertificateVerify fill HandshakeBuf split", server: padLeaf(fillPad)}, split: 7},
		{clientTest: clientTest{name: "Certificate past HandshakeBuf", server: padLeaf(fillPad + 1),
			wantErr: errMessageTooLarge, wantAlert: tlsraw.AlertInternalError}},
		{clientTest: clientTest{name: "Certificate past HandshakeBuf split", server: padLeaf(fillPad + 1),
			wantErr: errMessageTooLarge, wantAlert: tlsraw.AlertInternalError}, split: 7},
	}
	scfg := testServerConfig(scred)
	for _, test := range tests {
		name := cmp.Or(test.name, fmt.Sprintf("split=%d", test.split))
		t.Run(name, func(t *testing.T) {
			if err := test.run(&scfg); err != test.wantErr {
				t.Errorf("want error %v, got %v", test.wantErr, err)
			}
		})
	}
}

// handlerOp is one HandlerClient lifecycle operation.
type handlerOp uint8

const (
	hConfigure   handlerOp = iota + 1
	hReset                 // Reset.
	hOpen                  // Open.
	hServer                // The server answers the ClientHello; the client Sends its flight.
	hRecv                  // Recv of no bytes.
	hRecvBad               // Recv of a record of an unknown content type.
	hServerClose           // Recv of the server's close_notify.
	hSend                  // Send owing nothing.
	hSendRecord            // Send writing a record.
	hSeal                  // Seal of one byte.
	hClose                 // Close.
)

func (op handlerOp) String() string {
	return [...]string{hConfigure: "Configure", hReset: "Reset", hOpen: "Open", hServer: "server", hRecv: "Recv",
		hRecvBad: "RecvBad", hServerClose: "server close_notify", hSend: "Send", hSendRecord: "SendRecord",
		hSeal: "Seal", hClose: "Close"}[op]
}

type handlerStep struct {
	op      handlerOp
	wantErr error
}

// TestHandlerClientLifecycle calls every HandlerClient operation in every state, valid or not,
// from its zero value: each returns an error out of state, never panics, and only Reset leaves
// a failed or closed client.
func TestHandlerClientLifecycle(t *testing.T) {
	bad, eof, unexpected, closed := lneto.ErrBadState, io.EOF, tlsraw.AlertUnexpectedMessage, net.ErrClosed
	tests := []struct {
		name  string
		steps []handlerStep
	}{
		{name: "zero value", steps: []handlerStep{
			{hRecv, bad}, {hSend, bad}, {hSeal, bad}, {hClose, bad}, {hOpen, bad}, {hReset, nil}, {hOpen, bad},
			{hConfigure, nil}, {hOpen, nil},
		}},
		{name: "configured", steps: []handlerStep{
			{hConfigure, nil}, {hRecv, bad}, {hSend, bad}, {hSeal, bad}, {hClose, bad}, {hConfigure, nil}, {hOpen, nil},
		}},
		{name: "opened", steps: []handlerStep{
			{hConfigure, nil}, {hOpen, nil}, {hOpen, bad}, {hConfigure, bad}, {hSeal, bad}, {hSend, nil}, {hRecv, nil},
		}},
		{name: "close mid handshake", steps: []handlerStep{
			{hConfigure, nil}, {hOpen, nil}, {hClose, nil}, {hSendRecord, nil}, {hSend, nil}, {hRecv, eof}, {hClose, bad},
			{hOpen, bad}, {hConfigure, bad}, {hReset, nil}, {hOpen, nil},
		}},
		{name: "done", steps: []handlerStep{
			{hConfigure, nil}, {hOpen, nil}, {hServer, nil}, {hOpen, bad}, {hConfigure, bad}, {hSend, nil}, {hSeal, nil},
			{hRecv, nil}, {hReset, nil}, {hConfigure, nil}, {hOpen, nil},
		}},
		{name: "client closes first", steps: []handlerStep{
			{hConfigure, nil}, {hOpen, nil}, {hServer, nil}, {hClose, nil}, {hClose, bad}, {hSeal, closed}, {hSendRecord, nil},
			{hSend, nil}, {hRecv, nil}, {hServerClose, eof}, {hRecv, eof}, {hSend, nil}, {hClose, bad}, {hReset, nil}, {hOpen, nil},
		}},
		// Out keys wiped by Close: the alert cannot be sealed and never goes plaintext.
		{name: "failed after client close", steps: []handlerStep{
			{hConfigure, nil}, {hOpen, nil}, {hServer, nil}, {hClose, nil}, {hSendRecord, nil},
			{hRecvBad, bad}, {hSend, bad}, {hReset, nil}, {hOpen, nil},
		}},
		{name: "failed with close_notify queued", steps: []handlerStep{
			{hConfigure, nil}, {hOpen, nil}, {hServer, nil}, {hClose, nil},
			{hRecvBad, bad}, {hSendRecord, bad}, {hSend, bad},
		}},
		{name: "server closes first", steps: []handlerStep{
			{hConfigure, nil}, {hOpen, nil}, {hServer, nil}, {hServerClose, eof}, {hRecv, eof}, {hSeal, nil}, {hClose, nil},
			{hSendRecord, nil}, {hSend, nil}, {hSeal, closed}, {hRecv, eof},
		}},
		{name: "failed mid handshake", steps: []handlerStep{
			{hConfigure, nil}, {hOpen, nil}, {hRecvBad, unexpected}, {hSendRecord, unexpected}, {hSend, unexpected},
			{hRecv, unexpected}, {hSeal, unexpected}, {hClose, bad}, {hOpen, bad}, {hConfigure, bad}, {hReset, nil}, {hOpen, nil},
		}},
		{name: "failed done", steps: []handlerStep{
			{hConfigure, nil}, {hOpen, nil}, {hServer, nil}, {hRecvBad, unexpected}, {hSeal, unexpected},
			{hSendRecord, unexpected}, {hSend, unexpected}, {hClose, bad}, {hReset, nil}, {hConfigure, nil}, {hOpen, nil},
		}},
	}
	scfg := testServerConfig(newTestCred(t, 's'))
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var client HandlerClient
			cfg, res := testConfig(nil), testResources()
			out := make([]byte, tlsraw.MaxRecord)
			var hello []byte
			var server *testServer
			for i, step := range test.steps {
				var err error
				switch step.op {
				case hConfigure:
					err = client.Configure(&cfg, res)
				case hReset:
					client.Reset()
				case hOpen:
					var n int
					if n, err = client.Open(out); err == nil {
						hello = bytes.Clone(out[tlsraw.SizeHeaderRecord:n])
					}
				case hServer:
					server, err = handshakeServer(&client, &scfg, hello, out)
				case hRecv:
					_, _, err = client.Recv(nil)
				case hRecvBad:
					_, _, err = client.Recv([]byte{99, 3, 3, 0, 1, 0})
				case hServerClose:
					s := serverStream{buf: make([]byte, 64)}
					s.reset()
					s.record(&server.rk.out, tlsraw.ContentTypeAlert, []byte{1, 0}, 0)
					_, _, err = client.Recv(s.bytes())
				case hSend, hSendRecord:
					var n int
					if n, err = client.Send(out); (n > 0) != (step.op == hSendRecord) {
						t.Fatalf("step %d %v: Send wrote %d bytes", i, step.op, n)
					}
				case hSeal:
					_, _, err = client.Seal(out, []byte("x"))
				case hClose:
					err = client.Close()
				}
				if err != step.wantErr {
					t.Fatalf("step %d %v: want error %v, got %v", i, step.op, step.wantErr, err)
				}
				if _, _, reason := client.ErrReason(); (reason != nil || err == eof) && (keyed(res) || !internal.IsZeroed(res.HandshakeBuf...)) {
					t.Fatalf("step %d %v: ended client kept its handshake", i, step.op)
				}
			}
		})
	}
}

// handshakeServer has a test server answer hello and the client finish the handshake, Sending its
// flight to the server. It returns the server, keyed for application data.
func handshakeServer(client *HandlerClient, scfg *Config, hello, out []byte) (*testServer, error) {
	server := &testServer{test: &clientTest{}, cfg: *scfg, res: testResources()}
	if err := server.common.configure(&server.cfg, server.res, false); err != nil {
		return nil, err
	}
	serverHello, err := server.hello(hello, make([]byte, 4096))
	if err != nil {
		return nil, err
	}
	flight, err := server.flight(make([]byte, 4096))
	if err != nil {
		return nil, err
	}
	s := serverStream{buf: make([]byte, 8192)}
	s.reset()
	s.handshake(nil, serverHello, 0, nil)
	s.handshake(&server.rk.out, flight, 0, nil)
	var app []byte
	if err = server.common.asError(server.common.appInstallOwn(&server.rk)); err != nil {
		return nil, err
	} else if err = feed(client, s.bytes(), &app); err != nil {
		return nil, err
	}
	n, err := client.Send(out)
	if err != nil {
		return nil, err
	}
	return server, server.read(out[:n])
}

// TestHandlerClientSeal checks Seal fills dst with records of up to MaxPlaintext the server opens,
// writes an owed KeyUpdate first and refuses a dst that fits no record, writing nothing.
func TestHandlerClientSeal(t *testing.T) {
	const overhead = tlsraw.SizeHeaderRecord + 1 + tlsraw.SizeAEADTag
	tests := []struct {
		name    string
		p, dst  int  // Lengths of the plaintext and of dst.
		owe     bool // The server requested a KeyUpdate first.
		wantNP  int
		wantErr error
	}{
		{name: "one record", p: 100, dst: 200, wantNP: 100},
		{name: "records of MaxPlaintext", p: 40000, dst: 50000, wantNP: 40000},
		{name: "dst fits part", p: 100, dst: 50, wantNP: 50 - overhead},
		{name: "dst fits one byte", p: 10, dst: overhead + 1, wantNP: 1},
		{name: "dst fits no byte", p: 10, dst: overhead, wantErr: lneto.ErrShortBuffer},
		{name: "nothing to seal", p: 0, dst: 100},
		{name: "KeyUpdate owed", owe: true, p: 10, dst: 100, wantNP: 10},
		{name: "KeyUpdate owed alone", owe: true, p: 0, dst: sizeKeyUpdateRecord},
		{name: "KeyUpdate owed, no room after", owe: true, p: 10, dst: sizeKeyUpdateRecord + overhead, wantErr: lneto.ErrShortBuffer},
		{name: "KeyUpdate owed, no room", owe: true, p: 0, dst: sizeKeyUpdateRecord - 1, wantErr: lneto.ErrShortBuffer},
	}
	scfg := testServerConfig(newTestCred(t, 's'))
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var client HandlerClient
			cfg := testConfig(nil)
			if err := client.Configure(&cfg, testResources()); err != nil {
				t.Fatal(err)
			}
			out := make([]byte, max(test.dst, tlsraw.MaxRecord))
			n, err := client.Open(out)
			if err != nil {
				t.Fatal(err)
			}
			server, err := handshakeServer(&client, &scfg, bytes.Clone(out[tlsraw.SizeHeaderRecord:n]), out)
			if err != nil {
				t.Fatal(err)
			}
			if test.owe {
				s := serverStream{buf: make([]byte, 64)}
				s.reset()
				s.record(&server.rk.out, tlsraw.ContentTypeHandshake, rawMsg(tlsraw.HandshakeTypeKeyUpdate, 1), 0)
				var app []byte
				if err = feed(&client, s.bytes(), &app); err != nil {
					t.Fatal(err)
				}
			}
			p := make([]byte, test.p)
			for i := range p {
				p[i] = byte(i)
			}
			dst := out[:test.dst]
			n, np, err := client.Seal(dst, p)
			if err != test.wantErr || np != test.wantNP {
				t.Fatalf("Seal np=%d err=%v, want %d %v", np, err, test.wantNP, test.wantErr)
			} else if err != nil {
				if n != 0 {
					t.Fatalf("refused Seal wrote %d bytes", n)
				}
				return
			}
			recs := dst[:n]
			if test.owe {
				_, _, kn, _ := tlsraw.NextRecord(recs)
				if err = server.readKeyUpdate(recs[:kn]); err != nil {
					t.Fatal(err)
				}
				recs = recs[kn:]
			}
			var got []byte
			for len(recs) > 0 {
				_, _, rn, err := tlsraw.NextRecord(recs)
				if err != nil {
					t.Fatal(err)
				}
				content, ct, err := server.rk.in.Open(recs[:rn])
				if err != nil || ct != tlsraw.ContentTypeApplicationData || len(content) > tlsraw.MaxPlaintext {
					t.Fatalf("server Open %d bytes %v: %v", len(content), ct, err)
				}
				got = append(got, content...)
				recs = recs[rn:]
			}
			if !bytes.Equal(got, p[:np]) {
				t.Fatalf("server read %d bytes, want %d", len(got), np)
			} else if n, err = client.Send(out); n != 0 || err != nil {
				t.Fatalf("Send after Seal: %d %v", n, err) // The KeyUpdate was written once.
			}
		})
	}
}

// TestHandlerClientAllocs checks Seal and Recv of application data allocate nothing once connected.
func TestHandlerClientAllocs(t *testing.T) {
	const runs = 50
	var client HandlerClient
	cfg := testConfig(nil)
	if err := client.Configure(&cfg, testResources()); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, tlsraw.MaxRecord)
	n, err := client.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	scfg := testServerConfig(newTestCred(t, 's'))
	server, err := handshakeServer(&client, &scfg, bytes.Clone(out[tlsraw.SizeHeaderRecord:n]), out)
	if err != nil {
		t.Fatal(err)
	}
	s := serverStream{buf: make([]byte, (runs+1)*64)}
	s.reset()
	for range runs + 1 { // AllocsPerRun warms up with one more run.
		s.record(&server.rk.out, tlsraw.ContentTypeApplicationData, []byte("pong"), 0)
	}
	stream := s.bytes()
	p := []byte("ping")
	allocs := testing.AllocsPerRun(runs, func() {
		if _, _, err := client.Seal(out, p); err != nil {
			panic(err)
		}
		n, app, err := client.Recv(stream)
		if err != nil || string(app) != "pong" {
			panic(fmt.Sprint(app, err))
		}
		clear(app)
		stream = stream[n:]
	})
	if allocs != 0 {
		t.Errorf("Seal and Recv allocs=%v, want 0", allocs)
	}
}

// run has a HandlerClient handshake over records with clientTest.run's server, broken as test
// says, then exchange application data both ways and half-close each way. It returns the
// client's first error or what went wrong; a failed client must owe exactly its alert.
func (test *handlerTest) run(scfg *Config) error {
	ccfg, cres := testConfig(nil), testResources()
	if test.client != nil {
		test.client(&ccfg, &cres)
	}
	server := testServer{test: &test.clientTest, cfg: *scfg, res: testResources()}
	if test.server != nil {
		test.server(&server.cfg)
	}
	server.res.KeyExchanges = append(server.res.KeyExchanges, testHybrid())
	var client HandlerClient
	if err := client.Configure(&ccfg, cres); err != nil {
		return fmt.Errorf("client configure: %w", err)
	} else if err = server.common.configure(&server.cfg, server.res, false); err != nil {
		return fmt.Errorf("server configure: %w", err)
	}
	out := make([]byte, max(client.MinSendBuffer(), tlsraw.MaxRecord))
	n, err := client.Open(out)
	if err != nil {
		return fmt.Errorf("client open: %w", err)
	}
	serverHello, err := server.hello(out[tlsraw.SizeHeaderRecord:n], make([]byte, 4096))
	if err != nil {
		return fmt.Errorf("server hello: %w", err)
	}
	flight, err := server.flight(make([]byte, 8192))
	if err != nil {
		return fmt.Errorf("server flight: %w", err)
	}
	for msgs := flight; len(msgs) > 0; {
		test.flip(nextMessage(&msgs))
	}

	// The server's records up to its Finished, and post-handshake messages when early.
	s := serverStream{buf: make([]byte, 1<<17)}
	s.reset()
	test.inject1(&s, &server, beforeHello)
	s.handshake(nil, test.withPending(test.tampered(tlsraw.HandshakeTypeServerHello, serverHello)), test.split, nil)
	test.inject1(&s, &server, beforeFlight)
	s.handshake(&server.rk.out, test.withPending(flight), test.split, func() { test.inject1(&s, &server, inFlight) })
	if err = server.common.asError(server.common.appInstallOwn(&server.rk)); err != nil {
		return err
	}
	test.inject1(&s, &server, afterFlight)
	if test.postEarly {
		if err = test.postRecords(&s, &server); err != nil {
			return err
		}
	}
	var got []byte // Application data the client received.
	if err = s.e.Err(); err != nil {
		return err
	} else if err = feed(&client, s.bytes(), &got); err != nil {
		return test.failed(&client, cres, &server, out, err)
	}
	flightRead, err := test.drain(&client, cres, &server, out, false)
	if err != nil {
		return err
	} else if !flightRead {
		return errStillWaiting
	} else if !client.HandshakeDone() {
		return errors.New("client not done after its flight")
	}

	// After the client's flight.
	s.reset()
	test.inject1(&s, &server, afterClient)
	if !test.postEarly {
		if err = test.postRecords(&s, &server); err != nil {
			return err
		}
	}
	if err = feed(&client, s.bytes(), &got); err != nil {
		return test.failed(&client, cres, &server, out, err)
	} else if _, err = test.drain(&client, cres, &server, out, true); err != nil {
		return err
	}
	n, np, err := client.Seal(out, []byte("ping"))
	if err != nil || np != 4 {
		return fmt.Errorf("client Seal %d bytes: %v", np, err)
	} else if content, ct, err := server.rk.in.Open(out[:n]); err != nil || ct != tlsraw.ContentTypeApplicationData || string(content) != "ping" {
		return fmt.Errorf("server read % x: %v", content, err)
	}
	s.reset()
	s.record(&server.rk.out, tlsraw.ContentTypeApplicationData, []byte("pong"), 0)
	if err = feed(&client, s.bytes(), &got); err != nil {
		return fmt.Errorf("client Recv: %w", err)
	}

	// Half-close: the client's close_notify, then the server's data and close_notify.
	if err = client.Close(); err != nil {
		return fmt.Errorf("client Close: %w", err)
	} else if n, err = client.Send(out); err != nil {
		return fmt.Errorf("client Send close_notify: %w", err)
	} else if desc, err := server.readAlert(out[:n]); err != nil || desc != tlsraw.AlertCloseNotify {
		return fmt.Errorf("server read %v for close_notify: %v", desc, err)
	} else if n, err = client.Send(out); n != 0 || err != nil {
		return fmt.Errorf("client Send after close_notify: %d %v", n, err)
	} else if _, _, err = client.Seal(out, []byte("x")); err != net.ErrClosed {
		return fmt.Errorf("client Seal after Close: %v", err)
	}
	s.reset()
	s.record(&server.rk.out, tlsraw.ContentTypeApplicationData, []byte("late"), 0)
	s.record(&server.rk.out, tlsraw.ContentTypeAlert, []byte{1, 0}, 0)
	if err = feed(&client, s.bytes(), &got); err != io.EOF {
		return fmt.Errorf("client Recv of close_notify: %v", err)
	} else if _, _, err = client.Recv(nil); err != io.EOF {
		return fmt.Errorf("client Recv after close_notify: %v", err)
	} else if _, _, err = client.ErrReason(); err != nil || client.HandshakeDone() {
		return fmt.Errorf("closed client: ErrReason %v HandshakeDone %v", err, client.HandshakeDone())
	} else if keyed(cres) || !internal.IsZeroed(cres.HandshakeBuf...) {
		return errors.New("closed client kept its handshake")
	}
	var want []byte
	for _, r := range test.inject {
		if r.seal && r.ct == tlsraw.ContentTypeApplicationData {
			want = append(want, r.content...)
		}
	}
	if want = append(want, "pong"+"late"...); !bytes.Equal(got, want) {
		return fmt.Errorf("client received %q, want %q", got, want)
	}
	return nil
}

// drain has the client Send until it owes nothing and the server read each record: the client's
// flight when flightRead is false, then KeyUpdates. It reports whether the flight was read.
func (test *handlerTest) drain(client *HandlerClient, cres ConnResources, server *testServer, out []byte, flightRead bool) (bool, error) {
	for {
		n, err := client.Send(out)
		if err != nil {
			return flightRead, test.failed(client, cres, server, out, err)
		} else if n == 0 {
			return flightRead, nil
		} else if !flightRead {
			flightRead = true
			err = server.read(out[:n])
		} else {
			err = server.readKeyUpdate(out[:n])
		}
		if err != nil {
			return flightRead, err
		}
	}
}

// failed checks a client that failed with err: ErrReason agrees with test, its keys and
// HandshakeBuf are wiped, and Send owes the server exactly the alert sent, once, or none when
// received. It returns err.
func (test *handlerTest) failed(client *HandlerClient, cres ConnResources, server *testServer, out []byte, err error) error {
	alert, side, reason := client.ErrReason()
	want, ok := err.(tlsraw.AlertDescription)
	if !ok || test.wantAlert != tlsraw.AlertCloseNotify {
		want = test.wantAlert // Unset is close_notify, which no failure sends.
	}
	wantSide := SideSent
	if test.received {
		wantSide = SideReceived
	}
	if reason != err || side != wantSide || alert != want {
		return fmt.Errorf("client failed with %v: ErrReason %v %v %v, want %v %v", err, alert, side, reason, want, wantSide)
	} else if keyed(cres) || !internal.IsZeroed(cres.HandshakeBuf...) {
		return errors.New("handshake survived the client's failure")
	}
	n, sendErr := client.Send(out)
	if sendErr != err {
		return fmt.Errorf("Send after failure: %v, want %v", sendErr, err)
	} else if side == SideReceived && n != 0 {
		return errors.New("client answered the server's alert")
	} else if side == SideSent {
		desc, rerr := server.readAlert(out[:n])
		if rerr != errCannotOpen && (rerr != nil || desc != alert) {
			return fmt.Errorf("server read alert %v: %v, want %v", desc, rerr, alert)
		}
	}
	if n, sendErr = client.Send(out); n != 0 || sendErr != err {
		return fmt.Errorf("second Send after failure: %d %v", n, sendErr)
	}
	return err
}

// errCannotOpen is a client alert sealed with keys the server does not share.
var errCannotOpen = errors.New("test: server cannot open the client's record")

// readAlert reads the client's alert record, plaintext or sealed with rk.in: fatal, or a warning
// for close_notify.
func (s *testServer) readAlert(rec []byte) (tlsraw.AlertDescription, error) {
	ct, content, n, err := tlsraw.NextRecord(rec)
	if err != nil || n != len(rec) {
		return 0, fmt.Errorf("alert record % x", rec)
	} else if ct == tlsraw.ContentTypeApplicationData {
		if content, ct, err = s.rk.in.Open(rec); err != nil {
			return 0, errCannotOpen
		}
	}
	if ct != tlsraw.ContentTypeAlert || len(content) != 2 {
		return 0, fmt.Errorf("alert record content %v % x", ct, content)
	}
	desc := tlsraw.AlertDescription(content[1])
	if level := tlsraw.AlertLevel(content[0]); (desc == tlsraw.AlertCloseNotify) != (level == tlsraw.AlertLevelWarning) {
		return 0, fmt.Errorf("alert %v at level %d", desc, level)
	}
	return desc, nil
}

// inject1 appends test's records due at stage at.
func (test *handlerTest) inject1(s *serverStream, server *testServer, at handlerStage) {
	for _, r := range test.inject {
		if r.at != at {
			continue
		}
		var hc *tlsraw.HalfConn
		if r.seal {
			hc = &server.rk.out
		}
		s.record(hc, r.ct, r.content, r.length)
	}
}

// postRecords seals test.post, or a KeyUpdate requesting the client's, in handshake records of
// test.split bytes. The server updates its write key after the record a KeyUpdate ends in.
func (test *handlerTest) postRecords(s *serverStream, server *testServer) error {
	post := test.post
	if post == nil {
		post = rawMsg(tlsraw.HandshakeTypeKeyUpdate, 1)
	}
	post = test.withPending(post)
	var updates []int // Offsets where KeyUpdates end.
	for off, msgs := 0, post; len(msgs) > 0; {
		msg := nextMessage(&msgs)
		if off += len(msg); tlsraw.HandshakeType(msg[0]) == tlsraw.HandshakeTypeKeyUpdate {
			updates = append(updates, off)
		}
	}
	sent := 0
	for rec := range slices.Chunk(post, cmp.Or(test.split, len(post))) {
		s.record(&server.rk.out, tlsraw.ContentTypeHandshake, rec, 0)
		for sent += len(rec); len(updates) > 0 && updates[0] <= sent; updates = updates[1:] {
			if err := server.common.asError(server.common.appUpdateOwn(&server.rk)); err != nil {
				return err
			}
		}
	}
	return nil
}

// withPending returns msgs with an empty NewSessionTicket after the message of type test.pending:
// handshake bytes the client finds pending behind it.
func (test *clientTest) withPending(msgs []byte) []byte {
	if test.pending == 0 {
		return msgs
	}
	var out []byte
	for len(msgs) > 0 {
		msg := nextMessage(&msgs)
		if out = append(out, msg...); tlsraw.HandshakeType(msg[0]) == test.pending {
			out = append(out, rawMsg(tlsraw.HandshakeTypeNewSessionTicket)...)
		}
	}
	return out
}

// feed has client Recv every record of stream, appending application data to *app.
func feed(client *HandlerClient, stream []byte, app *[]byte) error {
	for len(stream) > 0 {
		n, data, err := client.Recv(stream)
		*app = append(*app, data...)
		clear(data)
		if err != nil {
			return err
		} else if n == 0 {
			return errors.New("client left a whole record unread")
		}
		stream = stream[n:]
	}
	return nil
}

// serverStream builds the records the server sends, in order.
type serverStream struct {
	buf []byte
	e   tlsraw.Encoder
}

func (s *serverStream) reset()        { s.e.Reset(s.buf, 0) }
func (s *serverStream) bytes() []byte { return s.buf[:s.e.Len()] }

// record appends a record of ct holding content, sealed with hc unless nil. Its header claims
// length when non-zero.
func (s *serverStream) record(hc *tlsraw.HalfConn, ct tlsraw.ContentType, content []byte, length int) {
	outer := ct
	if hc != nil {
		outer = tlsraw.ContentTypeApplicationData
	}
	start := s.e.StartRecord(outer)
	s.e.Bytes(content)
	if hc != nil {
		s.e.SealRecord(hc, start, ct)
	} else {
		s.e.EndRecord(start)
	}
	if length != 0 && !s.e.IsFailed() {
		binary.BigEndian.PutUint16(s.buf[start+3:], uint16(length))
	}
}

// handshake appends content in handshake records of split bytes, all of it when split is 0,
// sealed with hc unless nil. first runs after the first record when not nil.
func (s *serverStream) handshake(hc *tlsraw.HalfConn, content []byte, split int, first func()) {
	i := 0
	for rec := range slices.Chunk(content, cmp.Or(split, len(content))) {
		s.record(hc, tlsraw.ContentTypeHandshake, rec, 0)
		if i++; i == 1 && first != nil {
			first()
		}
	}
}
