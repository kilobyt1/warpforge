package warp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

type liteBind struct {
	bypassMark uint32
	udpConn    atomic.Pointer[net.UDPConn]
}

type endpointAddr struct {
	dst netip.AddrPort
}

func newLiteBind(bypassMark uint32) *liteBind {
	return &liteBind{bypassMark: bypassMark}
}

func (b *liteBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	var lc net.ListenConfig
	if ctrl := SocketControl(b.bypassMark, 0); ctrl != nil {
		lc.Control = ctrl
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", net.JoinHostPort("", strconv.Itoa(int(port))))
	if err != nil {
		return nil, 0, err
	}
	c := pc.(*net.UDPConn)
	if !b.udpConn.CompareAndSwap(nil, c) {
		c.Close()
		return nil, 0, errors.New("UDP bind is already open")
	}
	actual := uint16(c.LocalAddr().(*net.UDPAddr).Port)
	// Each receiver belongs to one generation. An old receiver must never
	// start reading a replacement socket when the device is brought back up.
	receive := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		return receiveUDP(c, bufs, sizes, eps)
	}
	return []conn.ReceiveFunc{receive}, actual, nil
}

func receiveUDP(c *net.UDPConn, bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 || len(eps) == 0 {
		return 0, errors.New("missing receive buffers")
	}
	for {
		n, addr, err := c.ReadFromUDPAddrPort(bufs[0])
		if err == nil {
			sizes[0] = n
			eps[0] = &endpointAddr{dst: addr}
			return 1, nil
		}
		if errors.Is(err, net.ErrClosed) {
			return 0, net.ErrClosed
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			continue
		}
		if isTransientUDPReadErr(err) {
			continue
		}
		return 0, err
	}
}

func (b *liteBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	c := b.udpConn.Load()
	if c == nil {
		return net.ErrClosed
	}
	addr, ok := ep.(*endpointAddr)
	if !ok || addr == nil {
		return errors.New("invalid UDP endpoint")
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, addr.dst); err != nil {
			return err
		}
	}
	return nil
}

func (b *liteBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &endpointAddr{dst: addr}, nil
}

func (b *liteBind) Close() error {
	c := b.udpConn.Swap(nil)
	if c == nil {
		return nil
	}
	return c.Close()
}

func (b *liteBind) SetMark(uint32) error { return nil }
func (b *liteBind) BatchSize() int       { return 1 }

func (e *endpointAddr) ClearSrc()           {}
func (e *endpointAddr) SrcToString() string { return "" }
func (e *endpointAddr) DstToString() string { return e.dst.String() }
func (e *endpointAddr) DstToBytes() []byte  { b, _ := e.dst.MarshalBinary(); return b }
func (e *endpointAddr) DstIP() netip.Addr   { return e.dst.Addr() }
func (e *endpointAddr) SrcIP() netip.Addr   { return netip.Addr{} }
