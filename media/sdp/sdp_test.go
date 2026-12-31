package sdp

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/soypat/lneto"
)

const session = "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=No Name\r\nt=0 0\r\na=control:*\r\n"

// render walks a description with every function of the package and writes what it finds, a line per section.
func render(b []byte) (string, error) {
	if err := Validate(b); err != nil {
		return "", err
	}
	var sb strings.Builder
	for {
		section, n, err := NextMedia(b)
		if err == io.EOF {
			return sb.String(), nil
		} else if err != nil {
			return "", fmt.Errorf("NextMedia after Validate: %w", err)
		}
		b = b[n:]
		if err = renderSection(&sb, section); err != nil {
			return "", err
		}
	}
}

func renderSection(sb *strings.Builder, section []byte) error {
	for len(section) > 0 {
		typ, value, n, err := NextLine(section)
		if err == io.EOF {
			break
		} else if err != nil {
			return fmt.Errorf("NextLine after Validate: %w", err)
		}
		section = section[n:]
		switch typ {
		case 'm':
			media, port, proto, formats, err := ParseMedia(value)
			if err != nil {
				return fmt.Errorf("ParseMedia after Validate: %w", err)
			}
			fmt.Fprintf(sb, "%s %d %s", media, port, proto)
			for {
				pt, n, err := NextFormat(formats)
				if err == io.EOF {
					break
				} else if err != nil {
					return err
				}
				formats = formats[n:]
				fmt.Fprintf(sb, " %d", pt)
			}
		case 'a':
			key, attr := CutAttribute(value)
			switch string(key) {
			case "rtpmap":
				pt, enc, clock, params, err := ParseRTPMap(attr)
				if err != nil {
					return err
				}
				fmt.Fprintf(sb, " [%d %s %d %q]", pt, enc, clock, params)
			case "fmtp":
				pt, params, err := ParseFmtp(attr)
				if err != nil {
					return err
				}
				fmt.Fprintf(sb, " {%d", pt)
				for {
					key, value, n, err := NextParam(params)
					if err != nil {
						break
					}
					params = params[n:]
					fmt.Fprintf(sb, " %s->%s", key, value)
				}
				sb.WriteByte('}')
			default:
				fmt.Fprintf(sb, " %s(%s)", key, attr)
			}
		}
	}
	sb.WriteByte('\n')
	return nil
}

func TestDescription(t *testing.T) {
	for _, test := range []struct {
		name    string
		raw     string
		want    string
		wantErr error
	}{
		{name: "no media", raw: session},
		{
			name: "ffmpeg h264",
			raw:  session + "m=video 5004 RTP/AVP 96\r\na=framerate:15\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 packetization-mode=1\r\n",
			want: "video 5004 RTP/AVP 96 framerate(15) [96 H264 90000 \"\"] {96 packetization-mode->1}\n",
		},
		{
			name: "static payload type", // No rtpmap.
			raw:  session + "m=video 5006 RTP/AVP 26\r\nb=AS:200\r\n",
			want: "video 5006 RTP/AVP 26\n",
		},
		{
			name: "camera with audio",
			raw: session + "m=video 0 RTP/AVP 96\r\na=recvonly\r\na=fmtp:96 profile-level-id=420029; packetization-mode=1; sprop-parameter-sets=Z0IA,aM4=\r\n" +
				"a=control:rtsp://10.0.0.7/a/trackID=1\r\nm=audio 0 RTP/AVP 0 97\r\na=rtpmap:97 L16/44100/2\r\na=control:trackID=2\r\n",
			want: "video 0 RTP/AVP 96 recvonly() {96 profile-level-id->420029 packetization-mode->1 sprop-parameter-sets->Z0IA,aM4=} control(rtsp://10.0.0.7/a/trackID=1)\n" +
				"audio 0 RTP/AVP 0 97 [97 L16 44100 \"2\"] control(trackID=2)\n",
		},
		{
			name: "lenient", // LF only, blank lines, port count, runs of spaces, empty params, no end of line at the end.
			raw:  "v=0\n\ns= \nm=video  49170/2   RTP/AVP  31  32 \na=fmtp:31  ;;a=1;b ;\n\r\na=x",
			want: "video 49170 RTP/AVP 31 32 {31 a->1 b->} x()\n",
		},
		{name: "empty", raw: "", wantErr: lneto.ErrInvalidField},
		{name: "not a description", raw: "<html></html>", wantErr: lneto.ErrInvalidField},
		{name: "no version", raw: "s=x\r\nm=video 0 RTP/AVP 96\r\n", wantErr: lneto.ErrInvalidField},
		{name: "unknown version", raw: "v=1\r\nm=video 0 RTP/AVP 96\r\n", wantErr: lneto.ErrUnsupported},
		{name: "line without type", raw: session + "=x\r\n", wantErr: lneto.ErrInvalidField},
		{name: "line without equals", raw: session + "a\r\n", wantErr: lneto.ErrInvalidField},
		// A control attribute ends up in a request line: a bare CR must not survive.
		{name: "bare CR", raw: session + "a=control:x\rEvil: 1\r\n", wantErr: lneto.ErrInvalidField},
		{name: "NUL", raw: session + "a=control:x\x00\r\n", wantErr: lneto.ErrInvalidField},
		{name: "media without formats", raw: session + "m=video 0 RTP/AVP\r\n", wantErr: lneto.ErrInvalidField},
		{name: "media port overflow", raw: session + "m=video 65536 RTP/AVP 96\r\n", wantErr: lneto.ErrInvalidField},
		{name: "media port not a number", raw: session + "m=video -1 RTP/AVP 96\r\n", wantErr: lneto.ErrInvalidField},
		{name: "payload type overflow", raw: session + "m=video 0 RTP/AVP 128\r\n", wantErr: lneto.ErrInvalidField},
		{name: "format not a payload type", raw: session + "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n", wantErr: lneto.ErrInvalidField},
		{name: "rtpmap without clock", raw: session + "m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264\r\n", wantErr: lneto.ErrInvalidField},
		{name: "rtpmap zero clock", raw: session + "m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/0\r\n", wantErr: lneto.ErrInvalidField},
		{name: "rtpmap clock overflow", raw: session + "m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/4294967296\r\n", wantErr: lneto.ErrInvalidField},
		{name: "rtpmap without encoding", raw: session + "m=video 0 RTP/AVP 96\r\na=rtpmap:96 /90000\r\n", wantErr: lneto.ErrInvalidField},
		{name: "fmtp without payload type", raw: session + "m=video 0 RTP/AVP 96\r\na=fmtp:a=1\r\n", wantErr: lneto.ErrInvalidField},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := render([]byte(test.raw))
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("want error %v, got %v", test.wantErr, err)
			} else if got != test.want {
				t.Fatalf("\nwant %q\ngot  %q", test.want, got)
			}
		})
	}
}

// The bytes read must line up with the next format whatever the spacing.
func TestNextFormat(t *testing.T) {
	for _, formats := range []string{"", " ", "96", "96 97", "96 97 ", "  96   97  0 "} {
		var got []string
		b := []byte(formats)
		pt, n, err := NextFormat(b)
		for ; err == nil; pt, n, err = NextFormat(b) {
			got = append(got, fmt.Sprint(pt))
			b = b[n:]
		}
		want := strings.Join(strings.Fields(formats), " ")
		if err != io.EOF || strings.Join(got, " ") != want {
			t.Errorf("%q: want %q, got %q: %v", formats, want, got, err)
		}
	}
}

// Any input must be walked to its end without a panic, and what Validate accepts must not fail the iterators.
func FuzzDescription(f *testing.F) {
	f.Add([]byte(session + "m=video 0 RTP/AVP 96 97\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 a=1;b\r\nm=audio 0 RTP/AVP 0\r\na=control:x\r\n"))
	f.Add([]byte("v=0\nm=video  49170/2 RTP/AVP 31\n\na=x"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if Validate(b) == nil {
			if _, err := render(b); err != nil && strings.Contains(err.Error(), "after Validate") {
				t.Error(err)
			}
		}
		for rest := b; ; {
			_, _, n, err := NextLine(rest)
			if err != nil {
				break
			} else if n <= 0 || n > len(rest) {
				t.Fatalf("read %d of %d bytes", n, len(rest))
			}
			rest = rest[n:]
		}
		ParseMedia(b)
		ParseRTPMap(b)
		ParseFmtp(b)
		for rest := b; ; {
			_, _, n, err := NextParam(rest)
			if err != nil {
				break
			} else if n <= 0 || n > len(rest) {
				t.Fatalf("read %d of %d bytes", n, len(rest))
			}
			rest = rest[n:]
		}
	})
}
