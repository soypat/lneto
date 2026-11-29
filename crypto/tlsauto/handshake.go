package tlsauto

import (
	"encoding/binary"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/internal/lcrypto"
	"github.com/soypat/lneto/crypto/tlsraw"
)

const (
	maxPeerCerts     = 8
	maxShared        = 32
	maxHashSize      = 48
	maxKeyLen        = 32
	maxOfferedScheme = 32
	maxRequestCtx    = 255
	sizeCVPrefix     = 64 + len(serverCVContext) + 1
)

type handshakeCommon struct {
	cfg   Config
	exchs []struct {
		inuse  bool
		scheme uint16
		e      Exchanger
	}
	suite Suite
	// peerName is the identity Verifier checks the peer's leaf against; cfg.ServerName on the client.
	peerName []byte
	// peerIsServer==true for clients. Defines key schedule mapping, CertificateVerify contexts and Verifier's role.
	peerIsServer bool
	// alpnOK reports that cfg.ALPN was negotiated.
	alpnOK bool

	ks tlsraw.KeySchedule
	// peerSchemes is the peer's signature_algorithms: what it accepts in our CertificateVerify.
	peerSchemes [maxOfferedScheme]uint16
	nPeerScheme uint8
	// certBuf keeps the peer's Certificate, since the HandshakeReader moves its
	// bytes before CertificateVerify arrives.
	certBuf []byte
	chain   peerChain

	cv            [sizeCVPrefix + maxHashSize]byte
	shared        [maxShared]byte
	ownHS, peerHS [maxHashSize]byte // Handshake traffic secrets.
	ownAP, peerAP [maxHashSize]byte // Application traffic secrets.
	verify        [maxHashSize]byte
}

func (common *handshakeCommon) reset(certBuf []byte) {
	common.zeroize()
	common.suite = Suite{}
	common.alpnOK = false
	common.nPeerScheme = 0
	common.certBuf = certBuf
}

func (common *handshakeCommon) zeroize() {
	common.ks.Zeroize()
	clear(common.cv[:])
	clear(common.shared[:])
	clear(common.ownHS[:])
	clear(common.peerHS[:])
	clear(common.ownAP[:])
	clear(common.peerAP[:])
	clear(common.verify[:])
	clear(common.certBuf)
	common.chain = peerChain{}
}

func (common *handshakeCommon) configure(cfg *Config, peerIsServer bool) {
	common.cfg = *cfg
	common.peerIsServer = peerIsServer
	common.peerName = nil

	// Every configure call discards old Exchangers.
	// common.exch = common.exch[:0]

}

func (common *handshakeCommon) setKeys(hc *tlsraw.HalfConn, aead AEADCipher, secret []byte) error {
	return common.ks.InstallKeys(hc, aead, common.suite.KeyLen, secret)
}

// checkExt validates the shape of an extension the peer sent and rejects duplicates.
func (hs *handshakeCommon) checkExt(ef tlsraw.ExtensionFrame, vld *lneto.Validator, seen *uint64) error {
	ef.ValidateType(vld, hs.peerIsServer)
	if vld.HasError() {
		vld.ResetErr()
		return tlsraw.AlertDecodeError
	}
	if typ := ef.Type(); typ < 64 {
		if *seen&(1<<typ) != 0 {
			return tlsraw.AlertIllegalParameter
		}
		*seen |= 1 << typ
	}
	return nil
}

// readCertificate copies the peer's Certificate message, RFC 8446 4.4.2, into
// certBuf and views its chain. Its certificate_request_context must be empty,
// as RFC 8446 4.3.2 requires outside post-handshake authentication.
func (common *handshakeCommon) readCertificate(msg []byte) error {
	body := msg[tlsraw.SizeHeaderHandshake:]
	if len(body) > len(common.certBuf) {
		return tlsraw.AlertBadCertificate
	}
	// Copied out because HandshakeReader.Next moves its buffer before CertificateVerify arrives.
	body = common.certBuf[:copy(common.certBuf, body)]
	if len(body) < 4 || body[0] != 0 {
		return tlsraw.AlertDecodeError
	}
	list := body[1:]
	if int(uint24(list)) != len(list)-3 {
		return tlsraw.AlertDecodeError
	}
	list = list[3:]
	common.chain = peerChain{}
	for len(list) > 0 {
		if len(list) < 3 {
			return tlsraw.AlertDecodeError
		}
		n := int(uint24(list))
		list = list[3:]
		if n == 0 || len(list) < n+2 {
			return tlsraw.AlertDecodeError
		}
		if common.chain.n == maxPeerCerts {
			return tlsraw.AlertBadCertificate
		}
		common.chain.certs[common.chain.n] = list[:n]
		common.chain.n++
		list = list[n:]
		extLen := int(binary.BigEndian.Uint16(list))
		if len(list) < 2+extLen {
			return tlsraw.AlertDecodeError
		}
		list = list[2+extLen:]
	}
	if common.chain.n == 0 {
		return tlsraw.AlertDecodeError
	}
	common.ks.AddMessage(msg)
	return nil
}

// readCertificateVerify has Verifier check the peer's chain and its signature
// over the transcript so far, RFC 8446 4.4.3, made with a scheme this side offered.
func (common *handshakeCommon) readCertificateVerify(msg []byte) (verifyFail bool, err error) {
	body := msg[tlsraw.SizeHeaderHandshake:]
	if len(body) < 4 || int(binary.BigEndian.Uint16(body[2:])) != len(body)-4 {
		return false, tlsraw.AlertDecodeError
	}
	scheme := binary.BigEndian.Uint16(body)
	if !hasScheme(common.cfg.Schemes, scheme) || legacyScheme(scheme) {
		return false, tlsraw.AlertIllegalParameter
	}
	_, peerContext := cvContext(common.peerIsServer)
	signed := common.cvContent(peerContext)
	err = common.cfg.Verifier.VerifyPeer(&common.chain, scheme, common.peerIsServer, common.peerName, signed, body[4:])
	if err != nil {
		return true, err
	}
	common.ks.AddMessage(msg)
	return false, nil
}

// cvContent builds the signed content of RFC 8446 4.4.3 for the transcript so far.
func (common *handshakeCommon) cvContent(context string) []byte {
	for i := range 64 {
		common.cv[i] = 0x20
	}
	copy(common.cv[64:], context)
	common.cv[sizeCVPrefix-1] = 0
	signed := common.cv[:sizeCVPrefix+common.ks.Size()]
	common.ks.TranscriptHash(signed[sizeCVPrefix:])
	return signed
}

// readFinished checks the peer's Finished, RFC 8446 4.4.4, against its
// handshake traffic secret, which it then wipes.
func (common *handshakeCommon) readFinished(msg []byte) error {
	size := common.ks.Size()
	common.ks.Finished(common.verify[:size], common.peerHS[:size])
	got := msg[tlsraw.SizeHeaderHandshake:]
	if len(got) != size {
		return tlsraw.AlertDecodeError
	} else if !lcrypto.ConstantTimeEqual(got, common.verify[:size]) {
		return tlsraw.AlertDecryptError
	}
	common.ks.AddMessage(msg)
	clear(common.peerHS[:])
	return nil
}

// ownScheme returns the scheme cfg.Credential signs CertificateVerify with, chosen
// from those the peer accepts, or 0 when there is no usable credential.
func (common *handshakeCommon) ownScheme() uint16 {
	cred := common.cfg.Credential
	if cred == nil || cred.NumCerts() == 0 {
		return 0
	}
	accepted := common.peerSchemes[:common.nPeerScheme]
	scheme := cred.Scheme(accepted)
	if legacyScheme(scheme) || !hasScheme(accepted, scheme) {
		return 0
	}
	return scheme
}

// writeCertificate encodes a Certificate message, RFC 8446 4.4.2, carrying
// cfg.Credential's chain, or no certificates when withChain is false, and adds
// it to the transcript.
func (common *handshakeCommon) writeCertificate(e *tlsraw.Encoder, reqCtx []byte, withChain bool) error {
	msg := e.StartMessage(tlsraw.HandshakeTypeCertificate)
	e.Uint8(uint8(len(reqCtx)))
	e.Bytes(reqCtx)
	list := e.Open(3)
	if withChain {
		cred := common.cfg.Credential
		for i := range cred.NumCerts() {
			data := e.Open(3)
			n, err := cred.Cert(e.Rest(), i)
			if err != nil {
				return err
			}
			e.Advance(n)
			e.Close(data, 3)
			e.Uint16(0) // No certificate extensions.
		}
	}
	e.Close(list, 3)
	common.ks.AddMessage(e.EndMessage(msg))
	return nil
}

// writeCertificateVerify signs the transcript so far with cfg.Credential, RFC
// 8446 4.4.3, and adds the message to the transcript.
func (common *handshakeCommon) writeCertificateVerify(e *tlsraw.Encoder, scheme uint16) error {
	ownContext, _ := cvContext(common.peerIsServer)
	signed := common.cvContent(ownContext)
	msg := e.StartMessage(tlsraw.HandshakeTypeCertificateVerify)
	e.Uint16(scheme)
	sig := e.Open(2)
	n, err := common.cfg.Credential.Sign(e.Rest(), signed, scheme)
	if err != nil {
		return err
	}
	e.Advance(n)
	e.Close(sig, 2)
	common.ks.AddMessage(e.EndMessage(msg))
	return nil
}

// writeFinished encodes this side's Finished, RFC 8446 4.4.4, adds it to the
// transcript and wipes this side's handshake traffic secret.
func (common *handshakeCommon) writeFinished(e *tlsraw.Encoder) {
	size := common.ks.Size()
	msg := e.StartMessage(tlsraw.HandshakeTypeFinished)
	if verify := e.Reserve(size); verify != nil {
		common.ks.Finished(verify, common.ownHS[:size])
	}
	common.ks.AddMessage(e.EndMessage(msg))
	clear(common.ownHS[:])
}

func uint24(b []byte) uint32 { return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2]) }
