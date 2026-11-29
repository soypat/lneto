package tlsauto

import (
	"hash"
	"io"
	"slices"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/internal/lcrypto"
)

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
	// Entropy is a source of randomness.
	Entropy func([]byte) (int, error)
	// Schemes offered in signature_algorithms. DefaultSchemes if empty.
	Schemes []uint16
	// Credential answers a CertificateRequest. Without it the client sends an empty Certificate.
	Credential Credential
	// Verifier checks the server chain and CertificateVerify.
	Verifier Verifier
	// ServerName is sent as SNI when set and is passed to Verifier.
	ServerName string
	// ALPN is the one protocol offered. The server must select it.
	ALPN string
	// MaxRecord bounds received record plaintext, tlsraw.MaxPlaintext if zero.
	MaxRecord int
}

// ConnResources stores algorithm implementations and memory needed for a single TLS connection to work.
// A single ConnResources struct must not be shared when configuring different active connections.
type ConnResources struct {
	// Suites in preference order.
	Suites []Suite
	// KeyExchanges get one key share each in the ClientHello, so the server never needs a HelloRetryRequest.
	KeyExchanges []KeyExchange
	// ReadBuf is the ring received records are framed and decrypted in.
	// Required [>= tlsraw.SizeHeaderRecord+MaxRecord+256], the largest record a server may send.
	ReadBuf []byte
	// WriteBuf holds sealed records until they are written. It must fit the
	// ClientHello and the client Certificate flight. Required [>= 512].
	WriteBuf []byte
	// HandshakeBuf is split in two halves: one reassembles handshake messages,
	// the other keeps the server Certificate until CertificateVerify. It is
	// wiped after the handshake. Required [>= 1024]; 8192 fits P-256 device
	// chains of a few certificates.
	HandshakeBuf []byte
}

// Suite is a TLS 1.3 cipher suite, RFC 8446 B.4. It stores all necessary memory needed for AEAD,Hash functioning.
type Suite struct {
	ID     uint16
	KeyLen int
	AEAD   lcrypto.AEADCipher
	// NewHash must return a new instance on every call.
	Hash hash.Hash
}

// KeyExchange is a key share group, RFC 8446 4.2.8.
type KeyExchange struct {
	ID             uint16
	ClientShareLen int
	ServerShareLen int
	SharedLen      int
	NewExchanger   lcrypto.Exchanger
}

/*
we likely do not want to offer defaultSchemes since we require users to pass in crypto impls
var _defaultSchemes = []uint16{
	uint16(tlsraw.SigECDSAP256SHA256),
	uint16(tlsraw.SigEd25519),
	uint16(tlsraw.SigECDSAP384SHA384),
	uint16(tlsraw.SigRSAPSSRSAESHA256),
	uint16(tlsraw.SigRSAPSSRSAESHA384),
	uint16(tlsraw.SigRSAPSSRSAESHA512),
}


func defaultSchemes() []uint16 {
	return slices.Clone(_defaultSchemes)
}
*/
// RFC 8446 4.1.3: ServerHello.random of a HelloRetryRequest.
var helloRetryRandom = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

const (
	serverCVContext = "TLS 1.3, server CertificateVerify"
	clientCVContext = "TLS 1.3, client CertificateVerify"
)

func cvContext(peerIsServer bool) (us, peer string) {
	if peerIsServer {
		return clientCVContext, serverCVContext
	}
	return serverCVContext, clientCVContext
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
