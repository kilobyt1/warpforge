// Package dnswire sends and verifies DNS questions over an explicitly provided
// transport. It never consults OS resolver settings or the hosts file.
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

type DialFunc func(context.Context, string, string) (net.Conn, error)

var (
	ErrTruncated = errors.New("truncated UDP DNS response")
	ErrName      = errors.New("DNS name does not exist")
)

// Query measures one UDP response, as used for provider checks.
func Query(ctx context.Context, dial DialFunc, serverIP, domain string, qtype dnsmessage.Type, timeout time.Duration) ([]string, time.Duration, error) {
	return ask(ctx, dial, serverIP, domain, qtype, timeout, false)
}

// Resolve also accepts complete replies from the same resolver over TCP
// if the initial UDP answer explicitly requested a larger transport.
func Resolve(ctx context.Context, dial DialFunc, serverIP, domain string, qtype dnsmessage.Type, timeout time.Duration) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ips, _, err := Query(ctx, dial, serverIP, domain, qtype, timeout)
	if errors.Is(err, ErrTruncated) {
		ips, _, err = ask(ctx, dial, serverIP, domain, qtype, timeout, true)
	}
	return ips, err
}

func ask(ctx context.Context, dial DialFunc, serverIP, domain string, qtype dnsmessage.Type, timeout time.Duration, tcp bool) ([]string, time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	name, err := dnsmessage.NewName(strings.TrimSuffix(domain, ".") + ".")
	if err != nil {
		return nil, 0, err
	}
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, 0, err
	}
	q := dnsmessage.Question{Name: name, Type: qtype, Class: dnsmessage.ClassINET}
	req := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{q},
	}
	msg, err := req.Pack()
	if err != nil {
		return nil, 0, err
	}

	qCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	t0 := time.Now()
	server, err := netip.ParseAddr(serverIP)
	if err != nil || !server.IsGlobalUnicast() || server.Zone() != "" || server.Is4In6() {
		return nil, 0, errors.New("expected a DNS server IP address")
	}
	network := "udp"
	if tcp {
		network = "tcp"
		msg = append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)
	}
	if server.Is4() {
		network += "4"
	} else {
		network += "6"
	}
	conn, err := dial(qCtx, network, net.JoinHostPort(serverIP, "53"))
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	stop := context.AfterFunc(qCtx, func() { conn.Close() })
	defer stop()

	deadline, _ := qCtx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, 0, err
	}
	if written, err := conn.Write(msg); err != nil {
		return nil, 0, err
	} else if written != len(msg) {
		return nil, 0, io.ErrShortWrite
	}
	var buf []byte
	var n int
	if tcp {
		var size [2]byte
		if _, err = io.ReadFull(conn, size[:]); err == nil {
			buf = make([]byte, binary.BigEndian.Uint16(size[:]))
			n, err = io.ReadFull(conn, buf)
		}
	} else {
		buf = make([]byte, 4096)
		n, err = conn.Read(buf)
	}
	if err := qCtx.Err(); err != nil {
		return nil, 0, err
	}
	if err != nil {
		return nil, 0, err
	}
	dt := time.Since(t0)
	ips, err := readAnswer(buf[:n], req.ID, q)
	return ips, dt, err
}

// readAnswer accepts only a matching, complete response and follows CNAMEs
// within its answer section. Extra records for unrelated names are ignored.
func readAnswer(packet []byte, id uint16, q dnsmessage.Question) ([]string, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(packet); err != nil {
		return nil, err
	}
	if !msg.Response || msg.ID != id || msg.OpCode != 0 || len(msg.Questions) != 1 {
		return nil, errors.New("unexpected DNS response")
	}
	got := msg.Questions[0]
	if got.Type != q.Type || got.Class != q.Class || !strings.EqualFold(got.Name.String(), q.Name.String()) {
		return nil, errors.New("DNS question mismatch")
	}
	if msg.Truncated {
		return nil, ErrTruncated
	}
	if msg.RCode == dnsmessage.RCodeNameError {
		return nil, ErrName
	}
	if msg.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("DNS error: %v", msg.RCode)
	}

	aliases := make(map[string]string)
	for _, rr := range msg.Answers {
		if alias, ok := rr.Body.(*dnsmessage.CNAMEResource); ok && rr.Header.Class == q.Class {
			aliases[strings.ToLower(rr.Header.Name.String())] = strings.ToLower(alias.CNAME.String())
		}
	}
	owner := strings.ToLower(q.Name.String())
	for i := 0; aliases[owner] != ""; i++ {
		if i >= len(aliases) {
			return nil, errors.New("CNAME loop in DNS response")
		}
		owner = aliases[owner]
	}
	seen := make(map[netip.Addr]bool)
	var ips []string
	for _, rr := range msg.Answers {
		if rr.Header.Class != q.Class || rr.Header.Type != q.Type || !strings.EqualFold(rr.Header.Name.String(), owner) {
			continue
		}
		var ip netip.Addr
		switch r := rr.Body.(type) {
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(r.A)
		case *dnsmessage.AAAAResource:
			ip = netip.AddrFrom16(r.AAAA)
		default:
			continue
		}
		if ip.IsGlobalUnicast() && !ip.Is4In6() && !seen[ip] {
			seen[ip] = true
			ips = append(ips, ip.String())
		}
	}
	return ips, nil
}
