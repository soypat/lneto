//go:build !tinygo && linux

package main

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/media/rtsp"
)

var _ rtsp.Credential = (*password)(nil)

// password answers Digest challenges, RFC 2617, and Basic ones, which give it away to whoever listens.
type password struct {
	user, pass string
	allowBasic bool
	cnonce     string // Required non-empty and random.
	count      uint32 // Requests authorized with nonce.
	nonce      string
}

// Rank implements [rtsp.Credential]. Digest is preferred, as it keeps the password secret.
func (pw *password) Rank(challenge []byte) int {
	scheme, params, _ := bytes.Cut(challenge, []byte(" "))
	if pw.allowBasic && bytes.EqualFold(scheme, []byte("Basic")) {
		return 1
	}
	algorithm := authParam(params, "algorithm")
	if bytes.EqualFold(scheme, []byte("Digest")) && (algorithm == "" || bytes.EqualFold([]byte(algorithm), []byte("MD5"))) {
		return 2
	}
	return 0
}

// Overhead implements [rtsp.Credential].
func (pw *password) Overhead() int {
	return 256 + 2*len(pw.user) + 2*len(pw.pass) + len(pw.cnonce)
}

// Authorize implements [rtsp.Credential].
func (pw *password) Authorize(dst, challenge []byte, method string, uri []byte) (n int, err error) {
	scheme, params, _ := bytes.Cut(challenge, []byte(" "))
	var auth []byte
	if bytes.EqualFold(scheme, []byte("Basic")) {
		auth = fmt.Appendf(nil, "Basic %s", base64.StdEncoding.EncodeToString([]byte(pw.user+":"+pw.pass)))
	} else {
		auth = pw.digest(params, method, string(uri))
	}
	if len(auth) > len(dst) {
		return 0, lneto.ErrShortBuffer
	}
	return copy(dst, auth), nil
}

func (pw *password) digest(params []byte, method, uri string) []byte {
	realm, nonce, opaque := authParam(params, "realm"), authParam(params, "nonce"), authParam(params, "opaque")
	if nonce != pw.nonce {
		pw.nonce, pw.count = nonce, 0
	}
	pw.count++
	secret := hexMD5(pw.user + ":" + realm + ":" + pw.pass)
	request := hexMD5(method + ":" + uri)
	auth := fmt.Appendf(nil, `Digest username="%s", realm="%s", nonce="%s", uri="%s"`, pw.user, realm, nonce, uri)
	if qop := authParam(params, "qop"); qop != "" { // "auth" is in any list of them.
		count := fmt.Sprintf("%08x", pw.count)
		response := hexMD5(secret + ":" + nonce + ":" + count + ":" + pw.cnonce + ":auth:" + request)
		auth = fmt.Appendf(auth, `, response="%s", qop=auth, nc=%s, cnonce="%s"`, response, count, pw.cnonce)
	} else {
		auth = fmt.Appendf(auth, `, response="%s"`, hexMD5(secret+":"+nonce+":"+request))
	}
	if opaque != "" {
		auth = fmt.Appendf(auth, `, opaque="%s"`, opaque)
	}
	return auth
}

func hexMD5(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// authParam returns the value of one of the comma separated parameters of a challenge, "" if absent.
func authParam(params []byte, name string) string {
	for len(params) > 0 {
		key, rest, _ := bytes.Cut(params, []byte("="))
		var value []byte
		rest = bytes.TrimLeft(rest, " \t")
		if quoted, ok := bytes.CutPrefix(rest, []byte(`"`)); ok {
			value, rest, _ = bytes.Cut(quoted, []byte(`"`))
			_, params, _ = bytes.Cut(rest, []byte(","))
		} else {
			value, params, _ = bytes.Cut(rest, []byte(","))
		}
		if bytes.EqualFold(bytes.TrimSpace(key), []byte(name)) {
			return string(bytes.TrimSpace(value))
		}
	}
	return ""
}
