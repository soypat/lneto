package tlsauto

import (
	"hash"
	"io"
	"slices"
	"strings"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/internal/lcrypto"
	"github.com/soypat/lneto/crypto/tlsraw"
	"github.com/soypat/lneto/internal"
)

//go:generate stringer -type=AlertSide,clientState -linecomment -output stringers.go .

// AlertSide tells who sent the alert behind a failure. Any side but SideOK is a failure.
// It goes beside the alert because the zero alert, close_notify, is an alert too.
type AlertSide uint8

const (
	// SideOK is no failure; the alert is meaningless.
	SideOK AlertSide = iota // ok
	// SideSent is a failure this side sent the alert for. A local error, i.e. a Credential's, may be its cause.
	SideSent // alert sent
	// SideReceived is a failure the peer sent the alert for.
	SideReceived // alert received from peer
	// SideUnsent is a failure no alert could be sent for, i.e. a broken transport: the peer was never told.
	// It always carries a local error.
	SideUnsent // alert unsent
)

// error returns local when set, else alert, and nil for SideOK. A local error without failure panics.
func (side AlertSide) error(alert tlsraw.AlertDescription, local error) error {
	if side == SideOK {
		if local != nil {
			panic("tlsauto: local error without failure: " + local.Error())
		}
		return nil
	} else if local != nil {
		return local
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
	// Verifier checks the server chain and CertificateVerify. Required. A rejection that is a fatal
	// [tlsraw.AlertDescription] is the alert sent, e.g. decrypt_error for a bad signature; any other,
	// close_notify and user_canceled included, sends bad_certificate.
	Verifier Verifier
	// SendServerName is sent as SNI when non-empty so the server can pick its certificate. DNS hostname consisting
	// of labels of letters, digits, '-' and '_'; no IP literal nor trailing dot (RFC 6066 3). Leave empty when dialing IP or as server.
	SendServerName string
	// ExpectName is the DNS name or IP literal [Verifier] checks the server's leaf against. Never sent over wire. Required for clients.
	ExpectName string
	// ALPN is the one protocol offered. The server must select it.
	ALPN string
	// MaxRecord bounds received record plaintext, [tlsraw.MaxPlaintext] if zero. RFC 8449 record_size_limit
	// is not sent yet: below MaxPlaintext the server must be configured to send no larger, or records fail with record_overflow.
	MaxRecord int
	// Paranoid set to true enables stricter memory security features at the cost of performance.
	Paranoid bool
}

func (cfg *Config) validate(peerIsServer bool) error {
	if cfg.Entropy == nil || cfg.Verifier == nil {
		return lneto.ErrInvalidConfig
	} else if len(cfg.Schemes) == 0 || len(cfg.Schemes) > maxOfferedScheme {
		return lneto.ErrInvalidConfig
	} else if len(cfg.ALPN) > 255 || len(cfg.ExpectName) > 255 || len(cfg.SendServerName) > 255 {
		return lneto.ErrInvalidConfig
	} else if cfg.MaxRecord < 0 || cfg.MaxRecord > tlsraw.MaxPlaintext || (cfg.MaxRecord > 0 && cfg.MaxRecord < 512) {
		return lneto.ErrInvalidConfig
	} else if peerIsServer != (len(cfg.ExpectName) > 0) {
		return lneto.ErrInvalidConfig
	} else if !peerIsServer && cfg.SendServerName != "" {
		return lneto.ErrInvalidConfig // A server sends no SNI.
	} else if cfg.SendServerName != "" && !isHostName(cfg.SendServerName) {
		return lneto.ErrInvalidConfig // RFC 6066 3: HostName is a DNS host name, never an IP literal.
	}
	return nil
}

// notHostChar matches every byte but those of a host name: LDH, RFC 1123 2.1, '_' as crypto/x509 accepts, and '.'.
var notHostChar = func() (set internal.ByteSet) {
	set.AddRange('a', 'z')
	set.AddRange('A', 'Z')
	set.AddRange('0', '9')
	set.Add("-_.")
	set.Invert()
	return set
}()

// isHostName reports name is dot separated labels of 1..63 host name bytes, RFC 1035 2.3.4, the last
// not all digits, RFC 3696 2. No IP literal passes: IPv4 ends in digits, IPv6 holds ':', '[' or '%'.
func isHostName(name string) bool {
	if notHostChar.IndexAny(name) >= 0 {
		return false
	}
	for {
		label, rest, more := strings.Cut(name, ".")
		if len(label) == 0 || len(label) > 63 {
			return false // Also a leading, doubled or trailing dot.
		} else if !more {
			return strings.TrimLeft(label, "0123456789") != ""
		}
		name = rest
	}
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
// Instances need not be comparable: a Suite's pairs are checked distinct and alike by use, Exchangers are trusted.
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

	// HandshakeBuf required [>= 1024] reassembles received messages.
	// It keeps ClientHello until ServerHello and peer Certificate until verify.
	// Must fit ClientHello, largest ServerHello, certificates and up to 520 bytes
	// of CertificateVerify so public chains of 2.5..4kB need 3082..4608B.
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

// distinct reports whether Hash pairs and AEAD pairs are distinct instances of one algorithm.
// Instance 1 must output what instance 0 did after instance 0 moved on: an alias would have moved too.
func (s *Suite) distinct(scratch []byte) bool {
	h0, h1 := s.Hash[0], s.Hash[1]
	h0.Reset()
	h1.Reset()
	want := h0.Sum(scratch[:0])
	h0.Write(want[:1])
	got := h1.Sum(scratch[len(want):len(want)])
	h0.Reset()
	if !internal.BytesEqual(want, got) {
		return false
	}
	a0, a1 := s.AEAD[0], s.AEAD[1]
	if a0.NonceSize() != 12 || a1.NonceSize() != 12 {
		return false // RFC 8446 5.3: every TLS 1.3 AEAD takes 12 byte nonces.
	}
	key, nonce := scratch[:s.KeyLen], scratch[s.KeyLen:s.KeyLen+12]
	clear(scratch[:s.KeyLen+12])
	tags := scratch[s.KeyLen+12 : s.KeyLen+12]
	err := a1.Rekey(key)
	if err == nil {
		err = a0.Rekey(key) // Fails if KeyLen disagrees with the AEAD.
	}
	if err == nil {
		want = a0.Seal(tags, nonce, nil, nil)
		key[0] = 1
		err = a0.Rekey(key)
	}
	if err == nil {
		got = a1.Seal(tags[len(want):len(want)], nonce, nil, nil)
	}
	a0.Zeroize()
	a1.Zeroize()
	return err == nil && slices.Equal(want, got)
}

// KeyExchange is a key share group, RFC 8446 4.2.8.
type KeyExchange struct {
	ID             uint16
	ClientShareLen int
	ServerShareLen int
	SharedLen      int
	Exchanger      Exchanger
}

// validate checks res can hold a connection receiving records of up to maxRecord plaintext.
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

// selectSuite negotiates the Suite with id, nil if res holds none.
// It panics if one was already negotiated: a handshake selects once per reset.
func (res *ConnResources) selectSuite(id uint16) *Suite {
	if res.suite != 0 {
		panic("tlsauto: suite selected before reset")
	}
	for i := range res.Suites {
		if res.Suites[i].ID == id {
			res.suite = uint8(i + 1)
			return &res.Suites[i]
		}
	}
	return nil
}

// selectKeyExchange negotiates the KeyExchange with id, nil if res holds none.
// It panics if one was already negotiated: a handshake selects once per reset.
func (res *ConnResources) selectKeyExchange(id uint16) *KeyExchange {
	if res.kex != 0 {
		panic("tlsauto: kex selected before reset")
	}
	for i := range res.KeyExchanges {
		if res.KeyExchanges[i].ID == id {
			res.kex = uint8(i + 1)
			return &res.KeyExchanges[i]
		}
	}
	return nil
}

// selectedSuite returns the negotiated Suite. Panics if suite not yet selected.
func (res *ConnResources) selectedSuite() *Suite {
	if res.suite == 0 {
		panic("tlsauto: queried unselected suite")
	}
	return &res.Suites[res.suite-1]
}

// selectedKeyExchange returns the negotiated KeyExchange. Panics if key exchange not yet selected.
func (res *ConnResources) selectedKeyExchange() *KeyExchange {
	if res.kex == 0 {
		panic("tlsauto: queried unselected kex")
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
// HandshakeBuf is left to the handshake and handler which wipe what each wrote.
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
