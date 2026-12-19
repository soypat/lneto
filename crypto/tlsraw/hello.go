package tlsraw

import (
	"encoding/binary"
	"io"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/internal/lcrypto"
	"github.com/soypat/lneto/crypto/internal/wire"
)

type HelloClientMsg struct {
	buf       []byte
	_extOff   int // cached, not part of message.
	extLen    uint16
	suitesLen uint16
	complen   uint8
	sidLen    uint8
}

func (d *HelloClientMsg) reset()        { *d = HelloClientMsg{} }
func (d *HelloClientMsg) extoff() int   { return d._extOff }
func (d *HelloClientMsg) SIDLen() uint8 { return d.buf[2+SizeHelloRandom] }

// Random returns the 32-byte client_random.
func (ch HelloClientMsg) Random() *[SizeHelloRandom]byte {
	return (*[SizeHelloRandom]byte)(ch.buf[2 : 2+SizeHelloRandom])
}

// Decode parses the HelloClientMsg body bytes. First byte is start of version.
// Decode fails if message is not complete.
func (d *HelloClientMsg) Decode(body []byte) (int, error) {
	d.reset()
	var dec decoder
	dec.Reset(body)
	dec.Advance(2 + SizeHelloRandom)
	sidLen := int(dec.Uint8())
	if sidLen > MaxSessionIDLen {
		dec.Fail(lneto.ErrInvalidLengthField)
	}
	dec.Advance(uint32(sidLen))
	suitesLen := int(dec.Uint16())
	if !dec.IsFailed() && (suitesLen < 2 || suitesLen%2 != 0) {
		dec.Fail(lneto.ErrInvalidLengthField)
	}
	dec.Advance(uint32(suitesLen))
	compLen := int(dec.Uint8())
	if !dec.IsFailed() && compLen == 0 {
		dec.Fail(lneto.ErrInvalidLengthField)
	}
	dec.Advance(uint32(compLen))
	extsLen := dec.Uint16()
	dec.Advance(uint32(extsLen))
	if dec.IsFailed() {
		return dec.Off(), dec.Err()
	}
	d.buf = body
	d._extOff = dec.Off() - int(extsLen)
	d.extLen = extsLen
	d.suitesLen = uint16(suitesLen)
	d.sidLen = uint8(sidLen)
	d.complen = uint8(compLen)
	return dec.Off(), nil
}

// SessionID returns legacy_session_id, which the server echoes.
func (h *HelloClientMsg) SessionID() []byte {
	const off = 2 + SizeHelloRandom + 1
	return h.buf[off : off+h.sidLen]
}

func (h *HelloClientMsg) Suites() []byte {
	off := 2 + SizeHelloRandom + 1 + int(h.sidLen) + 2
	return h.buf[off : off+int(h.suitesLen)]
}

func (h *HelloClientMsg) Compressions() []byte {
	off := 2 + SizeHelloRandom + 1 + int(h.sidLen) + 2 + int(h.suitesLen) + 1
	return h.buf[off : off+int(h.complen)]
}

func (h *HelloClientMsg) Extensions() []byte {
	off := h.extoff()
	return h.buf[off : off+int(h.extLen)]
}

type HelloServerMsg struct {
	buf     []byte
	_extOff int // cached, not part of message.
	extLen  uint16
	sidLen  uint8
}

func (d *HelloServerMsg) reset()      { *d = HelloServerMsg{} }
func (d *HelloServerMsg) extoff() int { return d._extOff }

// Random returns the 32-byte server_random.
func (h *HelloServerMsg) Random() *[SizeHelloRandom]byte {
	return (*[SizeHelloRandom]byte)(h.buf[2 : 2+SizeHelloRandom])
}

// SessionID returns legacy_session_id_echo, which must match the ClientHello's.
func (h *HelloServerMsg) SessionID() []byte {
	const off = 2 + SizeHelloRandom + 1
	return h.buf[off : off+int(h.sidLen)]
}

func (h *HelloServerMsg) CipherSuite() CipherSuite {
	off := 2 + SizeHelloRandom + 1 + int(h.sidLen)
	return CipherSuite(binary.BigEndian.Uint16(h.buf[off:]))
}

// Compression returns legacy_compression_method, which must be 0.
func (h *HelloServerMsg) Compression() uint8 {
	return h.buf[2+SizeHelloRandom+1+int(h.sidLen)+2]
}

func (h *HelloServerMsg) Extensions() []byte {
	off := h.extoff()
	return h.buf[off : off+int(h.extLen)]
}

// Decode parses the HelloServerMsg body bytes. First byte is start of version.
// Decode fails if message is not complete.
func (d *HelloServerMsg) Decode(body []byte) (int, error) {
	d.reset()
	var dec decoder
	dec.Reset(body)
	dec.Advance(2 + SizeHelloRandom)
	sidLen := int(dec.Uint8())
	if sidLen > MaxSessionIDLen {
		dec.Fail(lneto.ErrInvalidLengthField)
	}
	dec.Advance(uint32(sidLen))
	dec.Advance(2 + 1) // cipher_suite and legacy_compression_method.
	extsLen := dec.Uint16()
	dec.Advance(uint32(extsLen))
	if dec.IsFailed() {
		return dec.Off(), dec.Err()
	}
	d.buf = body
	d._extOff = dec.Off() - int(extsLen)
	d.extLen = extsLen
	d.sidLen = uint8(sidLen)
	return dec.Off(), nil
}

// NextKeyShare returns the group and key of the KeyShareEntry at the start of body and its length n.
// sentByServer is true when body was sent by a server, which sends a single entry, or only the group in a HelloRetryRequest.
func NextKeyShare(body []byte, sentByServer bool) (group NamedGroup, key []byte, n int, err error) {
	if len(body) < 2 {
		return 0, nil, 0, lneto.ErrTruncatedFrame
	}
	group = NamedGroup(binary.BigEndian.Uint16(body))
	if sentByServer && len(body) == 2 {
		return group, nil, 2, nil
	} else if len(body) < 4 {
		return 0, nil, 0, lneto.ErrTruncatedFrame
	}
	n = int(binary.BigEndian.Uint16(body[2:4]))
	if n == 0 {
		return 0, nil, 0, lneto.ErrInvalidLengthField
	} else if n > len(body)-4 {
		return 0, nil, 0, lneto.ErrTruncatedFrame
	} else if sentByServer && n != len(body)-4 {
		return 0, nil, 0, lneto.ErrInvalidLengthField
	}
	return group, body[4 : 4+n], 4 + n, nil
}

// NextCertificateEntry returns the cert_data and extensions of the CertificateEntry at the start of
// list, the certificate_list of a Certificate message, and its length n, RFC 8446 4.4.2.
// exts is the extension list without its length prefix.
func NextCertificateEntry(list []byte) (cert, exts []byte, n int, err error) {
	if len(list) < 3 {
		return nil, nil, 0, lneto.ErrTruncatedFrame
	}
	certLen := int(list[0])<<16 | int(list[1])<<8 | int(list[2])
	if certLen == 0 {
		return nil, nil, 0, lneto.ErrInvalidLengthField // cert_data<1..2^24-1>.
	} else if certLen > len(list)-3-2 {
		return nil, nil, 0, lneto.ErrTruncatedFrame // cert_data and the extensions length.
	}
	n = 3 + certLen
	extLen := int(binary.BigEndian.Uint16(list[n:]))
	if extLen > len(list)-n-2 {
		return nil, nil, 0, lneto.ErrTruncatedFrame
	}
	return list[3:n], list[n+2 : n+2+extLen], n + 2 + extLen, nil
}

// DecodeCertificate splits a Certificate message body, RFC 8446 4.4.2, into its
// certificate_request_context and the certificate_list walked by [NextCertificateEntry].
func DecodeCertificate(body []byte) (reqCtx, list []byte, err error) {
	if len(body) < 1 || len(body) < 1+int(body[0])+3 {
		return nil, nil, lneto.ErrTruncatedFrame // Context and the certificate_list length.
	}
	ctxEnd := 1 + int(body[0])
	n := int(body[ctxEnd])<<16 | int(body[ctxEnd+1])<<8 | int(body[ctxEnd+2])
	if rest := len(body) - ctxEnd - 3; n > rest {
		return nil, nil, lneto.ErrTruncatedFrame
	} else if n < rest {
		return nil, nil, lneto.ErrInvalidLengthField
	}
	return body[1:ctxEnd], body[ctxEnd+3:], nil
}

// DecodeCertificateVerify splits a CertificateVerify message body, RFC 8446 4.4.3, into its scheme and signature.
func DecodeCertificateVerify(body []byte) (scheme uint16, sig []byte, err error) {
	if len(body) < 4 {
		return 0, nil, lneto.ErrTruncatedFrame
	}
	if n := int(binary.BigEndian.Uint16(body[2:])); n > len(body)-4 {
		return 0, nil, lneto.ErrTruncatedFrame
	} else if n < len(body)-4 {
		return 0, nil, lneto.ErrInvalidLengthField
	}
	return binary.BigEndian.Uint16(body), body[4:], nil
}

const (
	cvContextServer = "TLS 1.3, server CertificateVerify"
	cvContextClient = "TLS 1.3, client CertificateVerify"
	// SizeCVContentPrefix is the length of the CertificateVerify signed content before the transcript hash, RFC 8446 4.4.3.
	SizeCVContentPrefix = 64 + len(cvContextServer) + 1
)

func _() {
	// SizeCVContentPrefix fits both contexts only if they are the same length.
	var x [1]struct{}
	_ = x[len(cvContextServer)-len(cvContextClient)]
}

// CertificateVerifyContent writes to dst the content a CertificateVerify signs, RFC 8446 4.4.3:
// 64 spaces, the context of the signer's role, a zero byte and transcriptHash. It panics if dst
// cannot fit SizeCVContentPrefix+len(transcriptHash).
func CertificateVerifyContent(dst []byte, sentByServer bool, transcriptHash []byte) []byte {
	context := cvContextClient
	if sentByServer {
		context = cvContextServer
	}
	content := dst[:SizeCVContentPrefix+len(transcriptHash)]
	for i := range 64 {
		content[i] = 0x20
	}
	copy(content[64:], context)
	content[SizeCVContentPrefix-1] = 0
	copy(content[SizeCVContentPrefix:], transcriptHash)
	return content
}

type ExtensionFrame struct {
	buf []byte
}

func NewExtensionFrame(buf []byte) (ExtensionFrame, error) {
	if len(buf) < 4 {
		return ExtensionFrame{}, lneto.ErrTruncatedFrame
	}
	n := int(binary.BigEndian.Uint16(buf[2:4]))
	if n > len(buf)-4 {
		return ExtensionFrame{}, lneto.ErrTruncatedFrame
	}
	return ExtensionFrame{buf: buf[:4+n]}, nil
}

// Type returns the extension type.
func (ef ExtensionFrame) Type() ExtensionType { return ExtensionType(binary.BigEndian.Uint16(ef.buf)) }

// Length returns the declared extension_data length.
func (ef ExtensionFrame) Length() uint16 { return binary.BigEndian.Uint16(ef.buf[2:4]) }

// Data is extension_data section of frame.
func (ef ExtensionFrame) Data() []byte { return ef.buf[4:] }

// RawData returns the extension bytes, type and length included. Its length is
// the distance to the next extension in a list.
func (ef ExtensionFrame) RawData() []byte { return ef.buf }

// ValidateType validates the overall data size and shape carried by extension without
// introspection into the actual data. sentByServer is true when the extension was
// sent by a server (ServerHello, HelloRetryRequest) and false when sent by a client.
func (ef ExtensionFrame) ValidateType(vld *lneto.Validator, sentByServer bool) (checked bool) {
	checked = true
	data := ef.Data()
	var err error
	switch ef.Type() {
	case ExtServerName:
		if sentByServer {
			// A server acknowledges the name with empty extension_data.
			if len(data) != 0 {
				err = lneto.ErrInvalidLengthField
			}
		} else {
			err = validateServerNames(data)
		}
	case ExtALPN:
		err = validateALPN(data, sentByServer)
	case ExtSupportedGroups, ExtSignatureAlgorithms, ExtSignatureAlgorithmsCert:
		if err = checkVec16(data); err != nil {
			break
		} else if len(data) < 4 || len(data)%2 != 0 {
			err = lneto.ErrInvalidLengthField
		}
	case ExtSupportedVersions:
		if sentByServer {
			// A server names the one selected version.
			if len(data) != 2 {
				err = lneto.ErrInvalidLengthField
			}
		} else if err = checkVec8(data); err != nil {
			break
		} else if len(data) < 3 || (len(data)-1)%2 != 0 {
			err = lneto.ErrInvalidLengthField
		}
	case ExtKeyShare:
		err = validateKeyShare(data, sentByServer)
	default:
		checked = false
	}
	if err != nil {
		vld.AddError(err)
	}
	return checked
}

func validateALPN(data []byte, sentByServer bool) error {
	// Shortest valid list is a single one-byte protocol name.
	if len(data) < 2+2 {
		return lneto.ErrTruncatedFrame
	} else if err := checkVec16(data); err != nil {
		return err
	}
	data = data[2:]
	if sentByServer {
		// A server names the one protocol it selected, RFC 7301 3.2, so the
		// single name fills the list. checkVec8 also rejects a zero-length name.
		return checkVec8(data)
	}
	for off := 0; off < len(data); {
		n := int(data[off])
		off++
		if n == 0 {
			// A zero-length name would make a walk unable to advance.
			return lneto.ErrInvalidLengthField
		} else if n > len(data)-off {
			return lneto.ErrTruncatedFrame
		}
		off += n
	}
	return nil
}

// validateServerNames validates a client's ServerNameList. It accepts the single
// host_name entry a TLS 1.3 client sends and nothing else: RFC 6066 3 permits at
// most one name per name_type and host_name is the only type ever defined, so a
// longer list is a peer doing something this stack has no reading of.
func validateServerNames(data []byte) error {
	// Shortest valid list is a single entry with a one-byte host name.
	if len(data) < 2+4 {
		return lneto.ErrTruncatedFrame
	} else if err := checkVec16(data); err != nil {
		return err
	}
	data = data[2:]
	if data[0] != 0 {
		return lneto.ErrInvalidField // Not host_name.
	}
	n := int(binary.BigEndian.Uint16(data[1:3]))
	data = data[3:]
	if n > len(data) {
		return lneto.ErrTruncatedFrame
	} else if n == 0 || n != len(data) {
		// A zero-length name, or a second entry after the first.
		return lneto.ErrInvalidLengthField
	}
	return nil
}

func validateKeyShare(data []byte, sentByServer bool) error {
	if sentByServer {
		_, _, _, err := NextKeyShare(data, true)
		return err
	} else if err := checkVec16(data); err != nil {
		return err
	}
	// Empty client_shares is legal: the client asks for a HelloRetryRequest.
	for data = data[2:]; len(data) > 0; {
		_, _, n, err := NextKeyShare(data, false)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func checkVec16(data []byte) error {
	if len(data) < 2 {
		return lneto.ErrTruncatedFrame
	}
	n := int(binary.BigEndian.Uint16(data))
	if n != len(data)-2 {
		if n > len(data)-2 {
			return lneto.ErrTruncatedFrame
		}
		return lneto.ErrInvalidLengthField
	}
	return nil
}

func checkVec8(data []byte) error {
	if len(data) < 1 {
		return lneto.ErrTruncatedFrame
	}
	n := int(data[0])
	if n != len(data)-1 {
		if n > len(data)-1 {
			return lneto.ErrTruncatedFrame
		}
		return lneto.ErrInvalidLengthField
	}
	return nil
}

// decoder provides a API to readably decode TLS packets, see [wire.Decoder].
type decoder struct {
	wire.DecoderErr
}

type encoderErr = wire.EncoderErr

// Encoder writes TLS structures to a fixed buffer, the counterpart of [decoder].
// A write past the end of buf fails the encoder and all later writes are dropped,
// so callers check Err once after writing.
type Encoder struct {
	encoderErr
}

// StartMessage writes a handshake message header whose length is set by EndMessage.
func (e *Encoder) StartMessage(typ HandshakeType) (start int) {
	start = e.Len()
	e.Uint8(uint8(typ))
	e.Open(3)
	return start
}

// EndMessage sets the length of the message started at start and returns the message.
func (e *Encoder) EndMessage(start int) []byte {
	e.Close(start+SizeHeaderHandshake, 3)
	return e.Since(start)
}

// StartRecord writes a TLSPlaintext header whose length is set by EndRecord.
func (e *Encoder) StartRecord(ct ContentType) (start int) {
	start = e.Len()
	e.Uint8(uint8(ct))
	e.Uint16(VersionTLS12)
	e.Open(2)
	return start
}

func (e *Encoder) EndRecord(start int) { e.Close(start+SizeHeaderRecord, 2) }

// Certificate writes a Certificate message, RFC 8446 4.4.2, holding chain's certificates
// written in place without extensions, and returns it for the transcript. A nil chain
// writes an empty certificate_list. Errors of chain fail the encoder.
func (e *Encoder) Certificate(reqCtx []byte, chain lcrypto.CertChain) []byte {
	msg := e.StartMessage(HandshakeTypeCertificate)
	if len(reqCtx) > 255 {
		e.Fail(lneto.ErrInvalidLengthField)
		return nil
	}
	e.Uint8(uint8(len(reqCtx)))
	e.Bytes(reqCtx)
	list := e.Open(3)
	if chain != nil {
		for i := range chain.NumCerts() {
			data := e.Open(3)
			n, err := chain.Cert(e.Rest(), i)
			if err == io.ErrShortBuffer {
				err = lneto.ErrShortBuffer // Same error as any write that does not fit.
			} else if err == nil && n == 0 {
				err = lneto.ErrInvalidLengthField // cert_data<1..2^24-1>.
			}
			if err != nil {
				e.Fail(err)
				return nil
			}
			e.Advance(n)
			e.Close(data, 3)
			e.Uint16(0) // No extensions.
		}
	}
	e.Close(list, 3)
	return e.EndMessage(msg)
}

// CertificateVerify writes a CertificateVerify message, RFC 8446 4.4.3, holding signer's
// signature of content under scheme written in place, and returns it for the transcript.
// Errors of signer fail the encoder.
func (e *Encoder) CertificateVerify(scheme uint16, signer lcrypto.Credential, content []byte) []byte {
	msg := e.StartMessage(HandshakeTypeCertificateVerify)
	e.Uint16(scheme)
	sig := e.Open(2)
	if e.IsFailed() {
		return nil // Signing is costly: skip it when the message cannot be written anyway.
	}
	n, err := signer.Sign(e.Rest(), content, scheme)
	if err == io.ErrShortBuffer {
		err = lneto.ErrShortBuffer // Same error as any write that does not fit.
	}
	if err != nil {
		e.Fail(err)
		return nil
	}
	e.Advance(n)
	e.Close(sig, 2)
	return e.EndMessage(msg)
}

// Finished writes a Finished message, RFC 8446 4.4.4, with the verify_data of ks's
// transcript keyed by secret, and returns it for the transcript. len(secret)==[KeySchedule.Size].
func (e *Encoder) Finished(ks *KeySchedule, secret []byte) []byte {
	msg := e.StartMessage(HandshakeTypeFinished)
	if verify := e.Reserve(ks.Size()); verify != nil {
		ks.Finished(verify, secret)
	}
	return e.EndMessage(msg)
}

// SignatureAlgorithms writes a signature_algorithms extension, RFC 8446 4.2.3, offering schemes.
func (e *Encoder) SignatureAlgorithms(schemes []uint16) {
	e.uint16ListExtension(ExtSignatureAlgorithms, schemes)
}

// StartExtension writes an extension header whose length EndExtension sets.
func (e *Encoder) StartExtension(typ ExtensionType) (start int) {
	start = e.Len()
	e.Uint16(uint16(typ))
	e.Open(2)
	return start
}

// EndExtension sets the length of the extension started at start.
func (e *Encoder) EndExtension(start int) { e.Close(start+4, 2) } // Past extension_type and length.

// SupportedVersions writes a supported_versions extension, RFC 8446 4.2.1, for TLS 1.3 only:
// a client's one-entry list, or the version a server selected.
func (e *Encoder) SupportedVersions(sentByServer bool) {
	ext := e.StartExtension(ExtSupportedVersions)
	if !sentByServer {
		e.Uint8(2)
	}
	e.Uint16(VersionTLS13)
	e.EndExtension(ext)
}

// SupportedGroups writes a supported_groups extension, RFC 8446 4.2.7, offering groups.
func (e *Encoder) SupportedGroups(groups []uint16) { e.uint16ListExtension(ExtSupportedGroups, groups) }

// ServerName writes a client's server_name extension, RFC 6066 3, naming one host_name.
// A server acknowledges it with an empty extension: StartExtension then EndExtension.
func (e *Encoder) ServerName(host string) {
	if len(host) == 0 || len(host) > 0xffff-3 {
		e.Fail(lneto.ErrInvalidLengthField) // HostName<1..2^16-1> in a ServerNameList<1..2^16-1>.
		return
	}
	ext := e.StartExtension(ExtServerName)
	list := e.Open(2)
	e.Uint8(0) // host_name.
	name := e.Open(2)
	copy(e.Reserve(len(host)), host) // Reserve is nil once failed. Copying a string allocates no []byte.
	e.Close(name, 2)
	e.Close(list, 2)
	e.EndExtension(ext)
}

// ALPN writes an application_layer_protocol_negotiation extension, RFC 7301 3.1, naming one
// protocol: the one a client offers, or the one a server selected.
func (e *Encoder) ALPN(protocol string) {
	if len(protocol) == 0 || len(protocol) > 255 {
		e.Fail(lneto.ErrInvalidLengthField) // ProtocolName<1..2^8-1>.
		return
	}
	ext := e.StartExtension(ExtALPN)
	list := e.Open(2)
	name := e.Open(1)
	copy(e.Reserve(len(protocol)), protocol)
	e.Close(name, 1)
	e.Close(list, 2)
	e.EndExtension(ext)
}

// KeyShareEntry writes a KeyShareEntry, RFC 8446 4.2.8, and returns its shareLen bytes of
// key_exchange for an Exchanger to fill, or nil if it failed. A client writes one per group
// in a list it opens in a key_share extension; a server's one entry is the whole extension_data.
func (e *Encoder) KeyShareEntry(group uint16, shareLen int) (share []byte) {
	if shareLen <= 0 || shareLen > 0xffff {
		e.Fail(lneto.ErrInvalidLengthField) // key_exchange<1..2^16-1>.
		return nil
	}
	e.Uint16(group)
	e.Uint16(uint16(shareLen))
	return e.Reserve(shareLen)
}

// uint16ListExtension writes an extension holding a non-empty vector of 16-bit values.
func (e *Encoder) uint16ListExtension(typ ExtensionType, list []uint16) {
	if len(list) == 0 {
		e.Fail(lneto.ErrInvalidLengthField)
		return
	}
	ext := e.StartExtension(typ)
	vec := e.Open(2)
	for _, v := range list {
		e.Uint16(v)
	}
	e.Close(vec, 2)
	e.EndExtension(ext)
}

// SealRecord protects with hc the content written since StartRecord returned start.
func (e *Encoder) SealRecord(hc *HalfConn, start int, ct ContentType) {
	plain := e.Since(start)
	if e.IsFailed() {
		return
	}
	rec, err := hc.Seal(plain, ct)
	if err != nil {
		e.Fail(err)
		return
	}
	e.Advance(len(rec) - len(plain)) // Commit the tag and content type Seal wrote into capacity.
}
