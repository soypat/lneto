package tlsauto

import (
	"encoding/binary"
	"errors"
	"slices"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/tlsraw"
)

const (
	maxPeerCerts     = 8
	maxShared        = 32
	maxHashSize      = 48
	minHashSize      = 32 // Smallest digest tlsraw.KeySchedule takes.
	maxKeyLen        = 32
	maxOfferedScheme = 32
	maxSignatureLen  = 512 // RSA-4096, the largest CertificateVerify signature a client flight is sized for.
	maxSuites        = 8
	maxKeyExchanges  = 4
	// maxHighExt bounds extension types from 64 in one block. Browsers send 5: two GREASE, ALPS, ECH, renegotiation_info.
	maxHighExt      = 8
	minWriteBuf     = 512
	minHandshakeBuf = 1024
	// recordSlack is what a TLSCiphertext adds to MaxRecord plaintext: content type, padding and tag, RFC 8446 5.2.
	recordSlack = 256
)

// Local limits a peer's handshake can exceed. They send internal_error, RFC 8446 6.2.
var (
	errMessageTooLarge = errors.New("tlsauto: handshake message larger than half of HandshakeBuf")
	errChainTooLong    = errors.New("tlsauto: peer chain longer than 8 certificates")
)

// handshakeCommon is the part of the RFC 8446 handshake both roles share: negotiation of
// res's instances, the key schedule and the authentication messages of 4.4. Secrets are
// named own and peer, so only the key schedule calls depend on the role.
type handshakeCommon struct {
	cfg Config
	// res holds the connection's instances and buffers, and which Suite and KeyExchange were negotiated.
	res ConnResources
	rd  entropyReader // Over cfg.Entropy, for Exchangers.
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
	// chain views the peer's Certificate kept in res.certBuf, since the
	// HandshakeReader moves its bytes before CertificateVerify arrives.
	chain peerChain

	cv            [tlsraw.SizeCVContentPrefix + maxHashSize]byte
	shared        [maxShared]byte
	ownHS, peerHS [maxHashSize]byte // Handshake traffic secrets.
	ownAP, peerAP [maxHashSize]byte // Application traffic secrets.
}

// configure validates cfg and res and starts over with them. It drops references to the
// previous instances without calling them: they may belong to another connection by now.
func (common *handshakeCommon) configure(cfg *Config, res ConnResources, peerIsServer bool) error {
	if err := cfg.validate(); err != nil {
		return err
	} else if err = res.validate(cfg.maxRecord()); err != nil {
		return err
	} else if peerIsServer && cfg.ServerName == "" {
		return lneto.ErrInvalidConfig // Verifier checks the server against it: without one any trusted chain would pass.
	}
	res.suite, res.kex = 0, 0
	*common = handshakeCommon{
		cfg:          *cfg,
		res:          res,
		rd:           entropyReader{fn: cfg.Entropy},
		peerIsServer: peerIsServer,
	}
	if peerIsServer {
		common.peerName = []byte(cfg.ServerName)
	}
	// res is ours now: start from no key material or handshake data, whatever its previous
	// owner or validate's scratch left.
	common.res.zeroize()
	clear(common.res.HandshakeBuf)
	return nil
}

// reset wipes record keys, every instance and the handshake for a new handshake.
// Record keys and AEADs are wiped together so no HalfConn is left over an unkeyed AEAD.
func (common *handshakeCommon) reset(rk *recordKeys) {
	rk.zeroize()
	common.res.zeroize()
	common.wipeHandshake()
	common.alpnOK = false
	common.nPeerScheme = 0
}

// wipeHandshake wipes what only the handshake needs: key schedule, secrets, key shares and
// the peer chain. Record keys stay live, and so do the negotiated Suite's AEADs.
func (common *handshakeCommon) wipeHandshake() {
	common.ks.Zeroize()
	common.res.zeroizeExchangers()
	clear(common.cv[:])
	clear(common.shared[:])
	clear(common.ownHS[:])
	clear(common.peerHS[:])
	clear(common.ownAP[:])
	clear(common.peerAP[:])
	clear(common.res.certBuf())
	common.chain = peerChain{}
}

// writeSignatureAlgorithms encodes the signature_algorithms extension of cfg.Schemes,
// sent in a ClientHello or CertificateRequest.
func (common *handshakeCommon) writeSignatureAlgorithms(e *tlsraw.Encoder) {
	e.SignatureAlgorithms(common.cfg.Schemes)
}

// readSignatureAlgorithms keeps the schemes of a signature_algorithms extension_data,
// those the peer accepts in this side's CertificateVerify. Schemes past maxOfferedScheme are dropped.
func (common *handshakeCommon) readSignatureAlgorithms(data []byte) error {
	if len(data) < 4 || len(data)%2 != 0 || int(binary.BigEndian.Uint16(data)) != len(data)-2 {
		return tlsraw.AlertDecodeError
	}
	common.nPeerScheme = 0
	for list := data[2:]; len(list) > 0 && int(common.nPeerScheme) < len(common.peerSchemes); list = list[2:] {
		common.peerSchemes[common.nPeerScheme] = binary.BigEndian.Uint16(list)
		common.nPeerScheme++
	}
	return nil
}

// useSuite negotiates the Suite with id and starts the key schedule on its hash.
func (common *handshakeCommon) useSuite(id uint16) error {
	s, err := common.res.selectSuite(id)
	if err != nil {
		return err
	}
	return common.ks.Configure(s.hashTranscript(), s.hashMAC(), true)
}

// clientShared negotiates the server's group and makes the shared secret with its share.
func (common *handshakeCommon) clientShared(group uint16, serverShare []byte) error {
	g, err := common.res.selectKeyExchange(group)
	if err != nil {
		return err
	} else if len(serverShare) != g.ServerShareLen {
		return tlsraw.AlertIllegalParameter
	}
	n, err := g.Exchanger.ClientShared(common.shared[:g.SharedLen], serverShare)
	if err != nil || n != g.SharedLen {
		return tlsraw.AlertIllegalParameter
	}
	return nil
}

// serverShared negotiates group, writes the server's share to dst and makes the shared secret with the client's share.
func (common *handshakeCommon) serverShared(group uint16, dst, clientShare []byte) (int, error) {
	g, err := common.res.selectKeyExchange(group)
	if err != nil {
		return 0, err
	} else if len(clientShare) != g.ClientShareLen {
		return 0, tlsraw.AlertIllegalParameter
	} else if len(dst) < g.ServerShareLen {
		return 0, lneto.ErrShortBuffer
	}
	// Errors are returned as is: a bad client share and failed entropy can't be told apart.
	n, nShared, err := g.Exchanger.ServerSharedRekey(dst[:g.ServerShareLen], common.shared[:g.SharedLen], clientShare, &common.rd)
	if err != nil {
		return 0, err
	} else if n != g.ServerShareLen || nShared != g.SharedLen {
		return 0, lneto.ErrInvalidConfig // Exchanger disagrees with its KeyExchange.
	}
	return n, nil
}

// handshakeKeys adds the hellos to the transcript, advances the key schedule with the
// shared secret and installs the handshake traffic keys of both directions. The shared
// secret and every key share are wiped. Both roles add the ClientHello first.
func (common *handshakeCommon) handshakeKeys(rk *recordKeys, clientHello, serverHello []byte) error {
	g := common.res.selectedKeyExchange()
	if g == nil || common.res.selectedSuite() == nil {
		return lneto.ErrBadState
	}
	common.ks.AddMessage(clientHello)
	common.ks.AddMessage(serverHello)
	size := common.ks.Size()
	own, peer := common.ownHS[:size], common.peerHS[:size]
	client, server := common.clientServer(own, peer)
	common.ks.Handshake(client, server, common.shared[:g.SharedLen])
	clear(common.shared[:])
	common.res.zeroizeExchangers()
	if err := common.installIn(rk, peer); err != nil {
		return err
	}
	return common.installOut(rk, own)
}

// addMessage adds a message the role handles itself, such as EncryptedExtensions, to the transcript.
func (common *handshakeCommon) addMessage(msg []byte) { common.ks.AddMessage(msg) }

// deriveMaster writes the application traffic secrets. The transcript must end at the server Finished.
func (common *handshakeCommon) deriveMaster() {
	size := common.ks.Size()
	common.ks.Master(common.clientServer(common.ownAP[:size], common.peerAP[:size]))
}

// installOwnApp keys rk.out with this side's application traffic secret, then wipes it.
func (common *handshakeCommon) installOwnApp(rk *recordKeys) error {
	err := common.installOut(rk, common.ownAP[:common.ks.Size()])
	clear(common.ownAP[:])
	return err
}

// installPeerApp keys rk.in with the peer's application traffic secret, then wipes it.
func (common *handshakeCommon) installPeerApp(rk *recordKeys) error {
	err := common.installIn(rk, common.peerAP[:common.ks.Size()])
	clear(common.peerAP[:])
	return err
}

// installIn keys rk.in with secret on the negotiated Suite's opening AEAD.
// installIn and installOut are the only key installs, so an AEAD serves one direction.
func (common *handshakeCommon) installIn(rk *recordKeys, secret []byte) error {
	s := common.res.selectedSuite()
	if s == nil {
		return lneto.ErrBadState
	}
	rk.in.Zeroize() // HalfConn.SetAEAD: wipe the installed key before replacing it.
	return common.ks.InstallKeys(&rk.in, s.aeadOpen(), s.KeyLen, secret)
}

// installOut keys rk.out with secret on the negotiated Suite's sealing AEAD.
func (common *handshakeCommon) installOut(rk *recordKeys, secret []byte) error {
	s := common.res.selectedSuite()
	if s == nil {
		return lneto.ErrBadState
	}
	rk.out.Zeroize()
	return common.ks.InstallKeys(&rk.out, s.aeadSeal(), s.KeyLen, secret)
}

// clientServer orders this side's and the peer's secrets as the key schedule takes them.
func (common *handshakeCommon) clientServer(own, peer []byte) (client, server []byte) {
	if common.peerIsServer {
		return own, peer
	}
	return peer, own
}

// expect rejects a message of the wrong type, or one with handshake bytes pending behind it
// at a key change, RFC 8446 5.1.
func expect(got, want tlsraw.HandshakeType, pendingAtKeyChange bool) error {
	if got != want || pendingAtKeyChange {
		return tlsraw.AlertUnexpectedMessage
	}
	return nil
}

// checkExt validates the shape of an extension and rejects duplicates.
func checkExt(ef tlsraw.ExtensionFrame, vld *lneto.Validator, sentByServer bool, seen *extSeen) error {
	ef.ValidateType(vld, sentByServer)
	if vld.HasError() {
		vld.ResetErr()
		return tlsraw.AlertDecodeError
	}
	return seen.add(uint16(ef.Type()))
}

// extSeen holds the extension types of one extension block, RFC 8446 4.2 forbids duplicates.
type extSeen struct {
	low  uint64             // Bit per type below 64.
	high [maxHighExt]uint16 // Types from 64 in arrival order, 0 marks a free slot.
}

// add records typ, failing if the block already holds it or maxHighExt types from 64.
func (seen *extSeen) add(typ uint16) error {
	if typ < 64 {
		if seen.low&(1<<typ) != 0 {
			return tlsraw.AlertIllegalParameter
		}
		seen.low |= 1 << typ
		return nil
	}
	n := slices.Index(seen.high[:], 0)
	if n < 0 || slices.Contains(seen.high[:n], typ) {
		return tlsraw.AlertIllegalParameter // Past maxHighExt typ can't be told apart from a duplicate.
	}
	seen.high[n] = typ
	return nil
}

// has reports whether the block holds typ.
func (seen *extSeen) has(typ tlsraw.ExtensionType) bool {
	if typ < 64 {
		return seen.low&(1<<typ) != 0
	}
	return slices.Contains(seen.high[:], uint16(typ)) // Free slots are 0, never a type from 64.
}

// alertFor returns the alert a handshake failing with err sends: err itself when a fatal alert,
// handshake_failure for a HelloRetryRequest, else otherwise. close_notify and user_canceled
// would read as an orderly end, so no failure sends them, whoever chose them.
func alertFor(err error, otherwise tlsraw.AlertDescription) tlsraw.AlertDescription {
	alert, ok := err.(tlsraw.AlertDescription)
	if ok && alert != tlsraw.AlertCloseNotify && alert != tlsraw.AlertUserCanceled {
		return alert
	} else if err == errHelloRetry {
		return tlsraw.AlertHandshakeFailure
	}
	return otherwise
}

// readCertificate copies the peer's Certificate message, RFC 8446 4.4.2, into
// certBuf and views its chain. Its certificate_request_context must be empty,
// as RFC 8446 4.3.2 requires outside post-handshake authentication, and its
// entries carry no extensions: they answer requests this side never makes, RFC 8446 4.2.
func (common *handshakeCommon) readCertificate(msg []byte) error {
	body := msg[tlsraw.SizeHeaderHandshake:]
	certBuf := common.res.certBuf()
	if len(body) > len(certBuf) {
		return errMessageTooLarge
	}
	// Copied out because HandshakeReader.Next moves its buffer before CertificateVerify arrives.
	body = certBuf[:copy(certBuf, body)]
	reqCtx, list, err := tlsraw.DecodeCertificate(body)
	if err != nil || len(reqCtx) != 0 {
		return tlsraw.AlertDecodeError
	}
	common.chain = peerChain{}
	for len(list) > 0 {
		cert, exts, n, err := tlsraw.NextCertificateEntry(list)
		if err != nil {
			return tlsraw.AlertDecodeError
		} else if len(exts) != 0 {
			return tlsraw.AlertUnsupportedExtension
		} else if common.chain.n == maxPeerCerts {
			return errChainTooLong
		}
		common.chain.certs[common.chain.n] = cert
		common.chain.n++
		list = list[n:]
	}
	if common.chain.n == 0 {
		// RFC 8446 4.4.2.4: a server must send certificates; a client may not, but it was asked to.
		if common.peerIsServer {
			return tlsraw.AlertDecodeError
		}
		return tlsraw.AlertCertificateRequired
	}
	common.ks.AddMessage(msg)
	return nil
}

// readCertificateVerify has Verifier check the peer's chain and its signature
// over the transcript so far, RFC 8446 4.4.3, made with a scheme this side offered.
func (common *handshakeCommon) readCertificateVerify(msg []byte) (verifyFail bool, err error) {
	scheme, sig, err := tlsraw.DecodeCertificateVerify(msg[tlsraw.SizeHeaderHandshake:])
	if err != nil {
		return false, tlsraw.AlertDecodeError
	} else if !hasScheme(common.cfg.Schemes, scheme) || legacyScheme(scheme) {
		return false, tlsraw.AlertIllegalParameter
	}
	signed := common.cvContent(common.peerIsServer)
	err = common.cfg.Verifier.VerifyPeer(&common.chain, scheme, common.peerIsServer, common.peerName, signed, sig)
	if err != nil {
		return true, err
	}
	common.ks.AddMessage(msg)
	return false, nil
}

// cvContent builds the content a CertificateVerify signs, RFC 8446 4.4.3, over the transcript so far.
func (common *handshakeCommon) cvContent(sentByServer bool) []byte {
	prefix := len(tlsraw.CertificateVerifyContent(common.cv[:], sentByServer, nil))
	signed := common.cv[:prefix+common.ks.Size()]
	common.ks.TranscriptHash(signed[prefix:])
	return signed
}

// readFinished checks the peer's Finished, RFC 8446 4.4.4, against its
// handshake traffic secret, which it then wipes.
func (common *handshakeCommon) readFinished(msg []byte) error {
	size := common.ks.Size()
	got := msg[tlsraw.SizeHeaderHandshake:]
	if len(got) != size {
		return tlsraw.AlertDecodeError // Checked here: the alert is tlsauto's to choose.
	} else if !common.ks.VerifyFinished(got, common.peerHS[:size]) {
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
	var chain CertChain
	if withChain {
		chain = common.cfg.Credential
	}
	common.ks.AddMessage(e.Certificate(reqCtx, chain)) // nil on failure, adding nothing.
	return e.Err()
}

// writeCertificateVerify signs the transcript so far with cfg.Credential, RFC
// 8446 4.4.3, and adds the message to the transcript.
func (common *handshakeCommon) writeCertificateVerify(e *tlsraw.Encoder, scheme uint16) error {
	content := common.cvContent(!common.peerIsServer)
	common.ks.AddMessage(e.CertificateVerify(scheme, common.cfg.Credential, content)) // nil on failure, adding nothing.
	return e.Err()
}

// writeFinished encodes this side's Finished, RFC 8446 4.4.4, adds it to the
// transcript and wipes this side's handshake traffic secret.
func (common *handshakeCommon) writeFinished(e *tlsraw.Encoder) {
	common.ks.AddMessage(e.Finished(&common.ks, common.ownHS[:common.ks.Size()]))
	clear(common.ownHS[:])
}
