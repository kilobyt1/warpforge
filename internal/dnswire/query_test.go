package dnswire

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func makeAnswer(name string, addr byte) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, addr}},
	}
}

func TestReadAnswer(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("example.invalid."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}
	alias := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class},
		Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("alias.example.invalid.")},
	}
	valid := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 56, Response: true}, Questions: []dnsmessage.Question{q},
		Answers: []dnsmessage.Resource{
			makeAnswer("alias.EXAMPLE.invalid.", 1), alias, makeAnswer("unrelated.invalid.", 2),
			makeAnswer("alias.example.invalid.", 1),
			{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("alias.example.invalid."), Class: q.Class}, Body: &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0x0d, 0xb8}}},
		},
	}
	packet, err := valid.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got, err := readAnswer(packet, 56, q)
	if err != nil || !reflect.DeepEqual(got, []string{"192.0.2.1"}) {
		t.Fatalf("answer %v %v", got, err)
	}
	for _, change := range []func(*dnsmessage.Message){
		func(m *dnsmessage.Message) { m.ID++ },
		func(m *dnsmessage.Message) { m.Response = false },
		func(m *dnsmessage.Message) { m.Truncated = true },
		func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeNameError },
		func(m *dnsmessage.Message) { m.Questions = nil },
		func(m *dnsmessage.Message) {
			m.Questions = []dnsmessage.Question{{Name: q.Name, Class: q.Class, Type: dnsmessage.TypeAAAA}}
		},
		func(m *dnsmessage.Message) {
			m.Answers = []dnsmessage.Resource{{Header: alias.Header, Body: &dnsmessage.CNAMEResource{CNAME: q.Name}}}
		},
	} {
		msg := valid
		change(&msg)
		packet, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if ips, err := readAnswer(packet, 56, q); err == nil || len(ips) > 0 {
			t.Errorf("accepted invalid answer: %v", ips)
		}
	}
	if _, err := readAnswer(packet[:len(packet)-1], 56, q); err == nil {
		t.Error("accepted a partial packet")
	}
}

func TestCancelInterruptsRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c, s := net.Pipe()
	defer s.Close()
	defer c.Close()
	done := make(chan error, 1)
	go func() {
		dial := func(context.Context, string, string) (net.Conn, error) { return c, nil }
		_, _, err := Query(ctx, dial, "192.0.2.1", "example.invalid", dnsmessage.TypeA, time.Minute)
		done <- err
	}()
	if err := s.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Read(make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("expected cancellation: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not interrupt the read")
	}
}

func TestTruncationUsesSameResolverAndFramedTCP(t *testing.T) {
	for _, server := range []string{"192.0.2.9", "2001:db8::9"} {
		var networks []string
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != net.JoinHostPort(server, "53") {
				t.Fatalf("unexpected destination %q", addr)
			}
			networks = append(networks, network)
			client, peer := net.Pipe()
			t.Cleanup(func() { _ = peer.Close() })
			go func() {
				defer peer.Close()
				wire := make([]byte, 1024)
				tcp := network[:3] == "tcp"
				if tcp {
					if _, err := io.ReadFull(peer, wire[:2]); err != nil {
						return
					}
					wire = make([]byte, binary.BigEndian.Uint16(wire[:2]))
					if _, err := io.ReadFull(peer, wire); err != nil {
						return
					}
				} else {
					n, err := peer.Read(wire)
					if err != nil {
						return
					}
					wire = wire[:n]
				}
				var m dnsmessage.Message
				if m.Unpack(wire) != nil {
					return
				}
				m.Response = true
				m.Truncated = !tcp
				if tcp {
					m.Answers = []dnsmessage.Resource{makeAnswer(m.Questions[0].Name.String(), 42)}
				}
				data, err := m.Pack()
				if err != nil {
					return
				}
				if tcp {
					if _, err := peer.Write(binary.BigEndian.AppendUint16(nil, uint16(len(data)))); err != nil {
						return
					}
				}
				_, _ = peer.Write(data)
			}()
			return client, nil
		}
		got, err := Resolve(t.Context(), dial, server, "example.invalid", dnsmessage.TypeA, 2*time.Second)
		suffix := "4"
		if server[0] == '2' {
			suffix = "6"
		}
		if err != nil || !reflect.DeepEqual(got, []string{"192.0.2.42"}) || !reflect.DeepEqual(networks, []string{"udp" + suffix, "tcp" + suffix}) {
			t.Errorf("wrong transport or answer %v %v %v", networks, got, err)
		}
	}
}

func TestNoImplicitDNS(t *testing.T) {
	for _, invalid := range []string{"not-an-ip", "", "127.0.0.1", "::", "::ffff:192.0.2.1"} {
		if _, err := Resolve(t.Context(), nil, invalid, "example.invalid", dnsmessage.TypeA, time.Second); err == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
}
