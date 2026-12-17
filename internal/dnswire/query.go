// Package dnswire sends DNS queries over an explicitly supplied DialFunc
// without consulting host resolver configuration or /etc/hosts.
package dnswire

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DialFunc dials UDP or TCP inside the target network path.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

var (
	ErrTruncated = errors.New("truncated UDP DNS response")
	ErrName      = errors.New("DNS name does not exist")
)

// Query performs a single UDP DNS query and returns matching A/AAAA IPs and RTT.
func Query(ctx context.Context, dial DialFunc, serverIP, domain string, qtype dnsmessage.Type, timeout time.Duration) ([]string, time.Duration, error) {
	return ask(ctx, dial, serverIP, domain, qtype, timeout, false)
}

// Resolve queries via UDP and retries the same resolver over TCP if the reply is truncated (TC=1).
func Resolve(ctx context.Context, dial DialFunc, serverIP, domain string, qtype dnsmessage.Type, timeout time.Duration) ([]string, time.Duration, error) {
	ips, dt, err := ask(ctx, dial, serverIP, domain, qtype, timeout, false)
	if errors.Is(err, ErrTruncated) {
		tcpIPs, tcpDT, tcpErr := ask(ctx, dial, serverIP, domain, qtype, timeout, true)
		return tcpIPs, dt + tcpDT, tcpErr
	}
	return ips, dt, err
}

func ask(ctx context.Context, dial DialFunc, serverIP, domain string, qtype dnsmessage.Type, timeout time.Duration, useTCP bool) ([]string, time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	server, err := netip.ParseAddr(strings.TrimSpace(serverIP))
	if err != nil || !server.IsGlobalUnicast() || server.Zone() != "" || server.Is4In6() {
		return nil, 0, errors.New("expected a valid DNS server IP")
	}
	fqdn := strings.TrimSuffix(strings.TrimSpace(domain), ".") + "."
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return nil, 0, err
	}

	var idBuf [2]byte
	if _, err := rand.Read(idBuf[:]); err != nil {
		return nil, 0, err
	}
	txID := binary.BigEndian.Uint16(idBuf[:])

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: txID, RecursionDesired: true})
	_ = b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: name, Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
		return nil, 0, err
	}
	pkt, err := b.Finish()
	if err != nil {
		return nil, 0, err
	}

	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	qCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	network := "udp4"
	if server.Is6() {
		network = "udp6"
	}
	if useTCP {
		if server.Is6() {
			network = "tcp6"
		} else {
			network = "tcp4"
		}
	}

	t0 := time.Now()
	conn, err := dial(qCtx, network, net.JoinHostPort(server.String(), "53"))
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	stopWatch := context.AfterFunc(qCtx, func() { _ = conn.Close() })
	defer stopWatch()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	if useTCP {
		framed := make([]byte, 2+len(pkt))
		binary.BigEndian.PutUint16(framed[:2], uint16(len(pkt)))
		copy(framed[2:], pkt)
		if _, err := conn.Write(framed); err != nil {
			return nil, 0, err
		}
	} else {
		if _, err := conn.Write(pkt); err != nil {
			return nil, 0, err
		}
	}

	var raw []byte
	if useTCP {
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return nil, 0, err
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen < 12 {
			return nil, 0, errors.New("short TCP DNS reply")
		}
		raw = make([]byte, msgLen)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return nil, 0, err
		}
	} else {
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, 0, err
		}
		raw = buf[:n]
	}
	dt := time.Since(t0)

	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return nil, dt, err
	}
	if !hdr.Response || hdr.ID != txID {
		return nil, dt, errors.New("mismatched DNS reply header")
	}
	if hdr.Truncated && !useTCP {
		return nil, dt, ErrTruncated
	}
	if hdr.RCode == dnsmessage.RCodeNameError {
		return nil, dt, ErrName
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		return nil, dt, fmt.Errorf("DNS rcode %d", hdr.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, dt, err
	}

	var ips []string
	for {
		ah, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return ips, dt, err
		}
		if ah.Type != qtype || ah.Class != dnsmessage.ClassINET {
			if err := p.SkipAnswer(); err != nil {
				return nil, dt, err
			}
			continue
		}
		switch ah.Type {
		case dnsmessage.TypeA:
			if r, err := p.AResource(); err == nil {
				ips = append(ips, netip.AddrFrom4(r.A).String())
			}
		case dnsmessage.TypeAAAA:
			if r, err := p.AAAAResource(); err == nil {
				ips = append(ips, netip.AddrFrom16(r.AAAA).String())
			}
		default:
			_ = p.SkipAnswer()
		}
	}
	return ips, dt, nil
}
