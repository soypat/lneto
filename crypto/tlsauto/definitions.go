package tlsauto

import (
	"hash"
	"io"
	"slices"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/internal/lcrypto"
	"github.com/soypat/lneto/crypto/tlsraw"
	"github.com/soypat/lneto/internal"
)

//go:generate stringer -type=AlertSide -linecomment -output stringers.go .

// AlertSide tells who sent the alert behind a failure, see [HandlerClient.ErrReason].
// Any side but SideOK is a failure.
type AlertSide uint8

const (
	SideOK       AlertSide = iota // ok
	SideSent                      // alert sent
	SideReceived                  // alert received from peer
	SideLocal                     // failed, no alert sent
)

// failErr is the error a failure reports: its cause, else its alert. nil when side is SideOK.
// A cause with SideOK is a failure whose side was lost: it panics.
func failErr(alert tlsraw.AlertDescription, side AlertSide, cause error) error {
	if side == SideOK {
		if cause != nil {
			panic("tlsauto: local error without a failure: " + cause.Error())
		}
		return nil
	} else if cause != nil {
		return cause
	}
	return alert
}

// Aliases so users outside lneto can name the interfaces of the internal lcrypto package.
type (
	AEADCipher = lcrypto.AEADCipher
	Exchanger  = lcrypto.Exchanger
	Credential = lcrypto.Credential
	Verifier   = lcrypto.Verifier
	CertChain  = lcrypto.CertChain
)

// Config configures a client Conn. Config may be shared when configuring different
// simultaneously active connections as long as [Config.Credential], [Config.Verifier] and [Config.Entropy] are concurrency-safe.
type Config struct {
	// Entropy fills dst with randomness, returning n=len(dst) or an error. Required.
	Entropy func(dst []byte) (n int, err error)
	// Schemes offered in signature_algorithms and accepted in the peer's CertificateVerify.
	// Required [1..32] entries.
	Schemes []uint16
	// Credential answers a CertificateRequest. Without it the client sends an empty Certificate.
	Credential Credential
	// Verifier checks the server chain and CertificateVerify. Required. A rejection that is a
	// [tlsraw.AlertDescription] is the alert sent, e.g. decrypt_error for a bad signature; any other sends bad_certificate.
	Verifier Verifier
	// ServerName is the DNS name or IP address Verifier checks the server's leaf against. Required.
	// Sent as SNI unless an IP address, RFC 6066 3.
	ServerName string
	// ALPN is the one protocol offered. The server must select it.
	ALPN string
	// MaxRecord bounds received record plaintext, [tlsraw.MaxPlaintext] if zero. RFC 8449 record_size_limit
	// is not sent yet: below MaxPlaintext the server must be configured to send no larger, or records fail with record_overflow.
	MaxRecord int
}

func (cfg *Config) validate() error {
	if cfg.Entropy == nil || cfg.Verifier == nil {
		return lneto.ErrInvalidConfig
	} else if len(cfg.Schemes) == 0 || len(cfg.Schemes) > maxOfferedScheme {
		return lneto.ErrInvalidConfig
	} else if len(cfg.ALPN) > 255 || len(cfg.ServerName) > 255 {
		return lneto.ErrInvalidConfig
	} else if cfg.MaxRecord < 0 || cfg.MaxRecord > tlsraw.MaxPlaintext || (cfg.MaxRecord > 0 && cfg.MaxRecord < 512) {
		return lneto.ErrInvalidConfig
	}
	return nil
}

// maxRecord returns the received record plaintext bound.
func (cfg *Config) maxRecord() int {
	if cfg.MaxRecord == 0 {
		return tlsraw.MaxPlaintext
	}
	return cfg.MaxRecord
}

// ConnResources stores algorithm implementations and memory needed for a single TLS connection to work.
// A single ConnResources struct must not be shared when configuring different active connections.
// Instances may be shared between entries of the same ConnResources since only one Suite and one
// KeyExchange are selected per connection, i.e: two SHA-256 Suites may share Hash instances.
// Instances need not be comparable: a Suite's pairs are checked distinct by use, Exchangers are trusted.
type ConnResources struct {
	// Suites in preference order. Required [1..8].
	Suites []Suite
	// KeyExchanges get one key share each in the ClientHello, so the server never needs a HelloRetryRequest.
	// Required [1..4] with distinct IDs and Exchanger instances, since all are keyed at once.
	// Each share is a key generation per handshake, slow for P-256 on MCUs: offer one group when the server's is known.
	KeyExchanges []KeyExchange
	// HandshakeBuf is split in two halves: one reassembles handshake messages,
	// the other keeps the peer Certificate until CertificateVerify. It is
	// wiped after the handshake. Required [>= 1024]; each half must fit the whole
	// Certificate message, so public server chains of 2.5-4 KB need 8192-10240.
	HandshakeBuf []byte

	// suite and kex are 1+index of the negotiated Suite and KeyExchange, 0 before negotiation.
	suite, kex uint8
}

// Suite is a TLS 1.3 cipher suite, RFC 8446 B.4. It stores the AEAD and hash instances the suite needs.
type Suite struct {
	ID     uint16
	KeyLen int
	// AEAD and Hash each hold two distinct instances of the suite's algorithm. tlsauto assigns their use.
	AEAD [2]AEADCipher
	Hash [2]hash.Hash
}

// roles of Suite instances:

func (s *Suite) aeadOpen() AEADCipher      { return s.AEAD[0] }
func (s *Suite) aeadSeal() AEADCipher      { return s.AEAD[1] }
func (s *Suite) hashTranscript() hash.Hash { return s.Hash[0] }
func (s *Suite) hashMAC() hash.Hash        { return s.Hash[1] }

// distinct reports whether Hash pairs and AEAD pairs are distinct instances.
func (s *Suite) distinct(scratch []byte) bool {
	h0, h1 := s.Hash[0], s.Hash[1]
	h0.Reset()
	h1.Reset()
	before := h1.Sum(scratch[:0])
	h0.Write(before[:1])
	after := h1.Sum(scratch[len(before):len(before)])
	h0.Reset()
	if !internal.BytesEqual(before, after) {
		return false
	}
	a0, a1 := s.AEAD[0], s.AEAD[1]
	if a0.NonceSize() != 12 {
		return false // RFC 8446 5.3: every TLS 1.3 AEAD takes 12 byte nonces.
	}
	key, nonce := scratch[:s.KeyLen], scratch[s.KeyLen:s.KeyLen+12]
	clear(scratch[:s.KeyLen+12])
	tags := scratch[s.KeyLen+12 : s.KeyLen+12]
	if a0.Rekey(key) != nil {
		return false // KeyLen disagrees with the AEAD.
	}
	before = a0.Seal(tags, nonce, nil, nil)
	key[0] = 1
	err := a1.Rekey(key)
	if err == nil {
		after = a0.Seal(tags[len(before):len(before)], nonce, nil, nil)
	}
	a0.Zeroize()
	a1.Zeroize()
	return err == nil && slices.Equal(before, after)
}

// KeyExchange is a key share group, RFC 8446 4.2.8.
type KeyExchange struct {
	ID             uint16
	ClientShareLen int
	ServerShareLen int
	SharedLen      int
	Exchanger      Exchanger
}

// validate checks res's instances and HandshakeBuf can run a handshake.
func (res *ConnResources) validate() error {
	if len(res.Suites) == 0 || len(res.Suites) > maxSuites ||
		len(res.KeyExchanges) == 0 || len(res.KeyExchanges) > maxKeyExchanges {
		return lneto.ErrInvalidConfig
	} else if len(res.HandshakeBuf) < minHandshakeBuf {
		return lneto.ErrInvalidConfig
	}
	for i := range res.Suites {
		s := &res.Suites[i]
		if s.ID == 0 || s.AEAD[0] == nil || s.AEAD[1] == nil || s.Hash[0] == nil || s.Hash[1] == nil {
			return lneto.ErrInvalidConfig
		}
		size := s.Hash[0].Size()
		if size != s.Hash[1].Size() || size < minHashSize || size > maxHashSize ||
			s.KeyLen <= 0 || s.KeyLen > maxKeyLen || s.KeyLen > size {
			return lneto.ErrInvalidConfig // Secrets are sized maxHashSize, keys maxKeyLen.
		} else if !s.distinct(res.HandshakeBuf) {
			return lneto.ErrInvalidConfig
		}
		for j := range i {
			if res.Suites[j].ID == s.ID {
				return lneto.ErrInvalidConfig
			}
		}
	}
	for i := range res.KeyExchanges {
		g := &res.KeyExchanges[i]
		if g.ID == 0 || g.Exchanger == nil || g.ClientShareLen <= 0 || g.ServerShareLen <= 0 ||
			g.SharedLen <= 0 || g.SharedLen > maxShared {
			return lneto.ErrInvalidConfig
		}
		for j := range i {
			if res.KeyExchanges[j].ID == g.ID {
				return lneto.ErrInvalidConfig // RFC 8446 4.2.8: one share per group.
			}
		}
	}
	return nil
}

// selectSuite negotiates the Suite with id. nil when not offered or one was already negotiated.
func (res *ConnResources) selectSuite(id uint16) *Suite {
	if res.suite != 0 {
		return nil
	}
	for i := range res.Suites {
		if res.Suites[i].ID == id {
			res.suite = uint8(i + 1)
			return &res.Suites[i]
		}
	}
	return nil
}

// selectKeyExchange negotiates the KeyExchange with id. nil when not offered or one was already negotiated.
func (res *ConnResources) selectKeyExchange(id uint16) *KeyExchange {
	if res.kex != 0 {
		return nil
	}
	for i := range res.KeyExchanges {
		if res.KeyExchanges[i].ID == id {
			res.kex = uint8(i + 1)
			return &res.KeyExchanges[i]
		}
	}
	return nil
}

// selectedSuite returns the negotiated Suite or nil.
func (res *ConnResources) selectedSuite() *Suite {
	if res.suite == 0 {
		return nil
	}
	return &res.Suites[res.suite-1]
}

// selectedKeyExchange returns the negotiated KeyExchange or nil.
func (res *ConnResources) selectedKeyExchange() *KeyExchange {
	if res.kex == 0 {
		return nil
	}
	return &res.KeyExchanges[res.kex-1]
}

// zeroizeExchangers wipes the private keys of every KeyExchange, all keyed by a ClientHello.
func (res *ConnResources) zeroizeExchangers() {
	for i := range res.KeyExchanges {
		res.KeyExchanges[i].Exchanger.Zeroize()
	}
}

// zeroize wipes every instance, not only the negotiated ones, and forgets the negotiation.
// HandshakeBuf is left to the handshake, which wipes it by halves.
func (res *ConnResources) zeroize() {
	res.zeroizeExchangers()
	for i := range res.Suites {
		s := &res.Suites[i]
		for j := range s.AEAD {
			s.AEAD[j].Zeroize()
			s.Hash[j].Reset()
		}
	}
	res.suite, res.kex = 0, 0
}

// reassemblyBuf is the half of HandshakeBuf handshake messages are reassembled in.
func (res *ConnResources) reassemblyBuf() []byte { return res.HandshakeBuf[:len(res.HandshakeBuf)/2] }

// certBuf is the half of HandshakeBuf that keeps the peer's Certificate until CertificateVerify.
func (res *ConnResources) certBuf() []byte { return res.HandshakeBuf[len(res.HandshakeBuf)/2:] }

// recordKeys is the record protection of both directions. The AEADs belong to the negotiated Suite.
type recordKeys struct {
	in, out tlsraw.HalfConn
}

func (rk *recordKeys) zeroize() {
	rk.in.Zeroize()
	rk.out.Zeroize()
}

// entropyReader adapts [Config.Entropy] to the io.Reader lcrypto takes.
// Passed by pointer it allocates neither on gc nor on TinyGo.
type entropyReader struct {
	fn func([]byte) (int, error)
}

func (r *entropyReader) Read(b []byte) (int, error) {
	n, err := r.fn(b)
	if err == nil && n != len(b) {
		err = io.ErrUnexpectedEOF // Entropy must fill b. Also stops a 0,nil source looping io.ReadFull.
	}
	return n, err
}

// RFC 8446 4.1.3: ServerHello.random of a HelloRetryRequest.
var helloRetryRandom = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

// legacyScheme reports SHA-1 and RSASSA-PKCS1-v1_5 schemes, which RFC 8446 4.2.3 forbids in CertificateVerify.
func legacyScheme(s uint16) bool {
	h, sig := s>>8, s&0xff
	return h == 0x02 || (sig == 0x01 && h <= 0x06)
}

func hasScheme(list []uint16, s uint16) bool {
	return slices.Contains(list, s)
}

var _ CertChain = (*peerChain)(nil) // compile time guarantee of interface implementation.

// peerChain is a simple in-memory, hard-limited [CertChain] implementation for storing peer certificate messages.
type peerChain struct {
	certs [maxPeerCerts][]byte
	n     int
}

func (p *peerChain) NumCerts() int { return p.n }

func (p *peerChain) Cert(dst []byte, i int) (int, error) {
	if i < 0 || i >= p.n {
		return 0, lneto.ErrInvalidConfig
	} else if len(dst) < len(p.certs[i]) {
		return len(p.certs[i]), io.ErrShortBuffer
	}
	return copy(dst, p.certs[i]), nil
}

func (p *peerChain) CertView(i int) ([]byte, error) {
	if i < 0 || i >= p.n {
		return nil, lneto.ErrInvalidConfig
	}
	return p.certs[i], nil
}
