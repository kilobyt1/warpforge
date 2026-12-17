package dnswire

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func buildDNSReply(req []byte, truncated bool, ip [4]byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(req)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		RecursionDesired:   hdr.RecursionDesired,
		RecursionAvailable: true,
		Truncated:          truncated,
	})
	_ = b.StartQuestions()
	_ = b.Question(q)
	if !truncated {
		_ = b.StartAnswers()
		_ = b.AAAAResource(
			dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1}},
		)
		_ = b.AResource(
			dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.AResource{A: ip},
		)
	}
	return b.Finish()
}

func TestResolveRetriesOverTCPWhenTruncated(t *testing.T) {
	var tcpCalled bool
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			if network == "tcp4" || network == "tcp" {
				tcpCalled = true
				var lbuf [2]byte
				if _, err := io.ReadFull(c2, lbuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lbuf[:]))
				req := make([]byte, n)
				if _, err := io.ReadFull(c2, req); err != nil {
					return
				}
				resp, err := buildDNSReply(req, false, [4]byte{203, 0, 113, 10})
				if err != nil {
					return
				}
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
				copy(out[2:], resp)
				_, _ = c2.Write(out)
				return
			}
			buf := make([]byte, 1024)
			n, err := c2.Read(buf)
			if err != nil {
				return
			}
			resp, err := buildDNSReply(buf[:n], true, [4]byte{})
			if err != nil {
				return
			}
			_, _ = c2.Write(resp)
		}()
		return c1, nil
	}

	ips, _, err := Resolve(context.Background(), dial, "1.1.1.1", "example.com", dnsmessage.TypeA, 2*time.Second)
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if !tcpCalled {
		t.Fatal("expected TCP fallback after truncated UDP response")
	}
	if len(ips) != 1 || ips[0] != "203.0.113.10" {
		t.Fatalf("unexpected IPs: %v", ips)
	}
}

func TestResolveRejectsInvalidServerIP(t *testing.T) {
	dial := func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("should not dial")
	}
	if _, _, err := Resolve(context.Background(), dial, "127.0.0.1", "example.com", dnsmessage.TypeA, time.Second); err == nil {
		t.Fatal("expected loopback DNS IP to be rejected")
	}
}
