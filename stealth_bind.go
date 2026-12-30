package wireproxy

// WireGuard-over-TLS ("Stealth") transport bind for Proton VPN endpoints.
//
// Proton's WireGuard TCP/TLS servers speak the TunSafe wire protocol:
//   - a TCP connection upgraded to TLS (port 443),
//   - inside TLS, every WireGuard packet is prefixed with a 2-byte TunSafe
//     header: top 2 bits = type (00 normal, 10 shortened data packet),
//     lower 14 bits = payload length.
//
// This file implements conn.Bind on top of that framing so wireproxy can be
// used on networks where UDP is blocked. Enable it in the config with:
//
//	[Interface]
//	Stealth = true
//	# StealthSNI = s3.amazonaws.com (optional, auto-generated otherwise)
//
// and point the peer Endpoint at the server's TCP/TLS port, e.g.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

const (
	tunSafeNormalType = uint8(0b00)
	tunSafeDataType   = uint8(0b10)

	wgDataPrefix      = 4
	wgDataHeaderSize  = 16
	wgDataPrefixSize  = 8
	maxTunSafePayload = 0x3FFF
)

// tunSafeState tracks WG packet header state for the shortened data framing.
type tunSafeState struct {
	sendPrefix []byte
	sendCount  uint64
	recvPrefix []byte
	recvCount  uint64
}

func newTunSafeState() *tunSafeState {
	return &tunSafeState{
		sendPrefix: make([]byte, wgDataPrefixSize),
		recvPrefix: make([]byte, wgDataPrefixSize),
	}
}

func (ts *tunSafeState) wgToTunSafe(wgPacket []byte) []byte {
	wgLen := len(wgPacket)
	if wgLen < wgDataHeaderSize {
		return ts.wgToTunSafeNormal(wgPacket)
	}

	wgPrefix := wgPacket[:wgDataPrefixSize]
	var wgCount uint64
	binary.Read(bytes.NewReader(wgPacket[wgDataPrefixSize:wgDataHeaderSize]), binary.LittleEndian, &wgCount)

	prefixMatch := bytes.Equal(wgPrefix, ts.sendPrefix)
	if prefixMatch && wgCount == ts.sendCount+1 {
		ts.sendCount++
		return ts.wgToTunSafeData(wgPacket)
	}

	if wgPacket[0] == wgDataPrefix {
		copy(ts.sendPrefix, wgPrefix)
		ts.sendCount = wgCount
	}
	return ts.wgToTunSafeNormal(wgPacket)
}

func (ts *tunSafeState) wgToTunSafeNormal(wgPacket []byte) []byte {
	payloadSize := len(wgPacket)
	result := make([]byte, payloadSize+2)
	result[0] = uint8(payloadSize >> 8)
	result[1] = uint8(payloadSize & 0xFF)
	copy(result[2:], wgPacket)
	return result
}

func (ts *tunSafeState) wgToTunSafeData(wgPacket []byte) []byte {
	payloadSize := len(wgPacket) - wgDataHeaderSize
	result := make([]byte, payloadSize+2)
	result[0] = uint8(tunSafeDataType<<6 | uint8(payloadSize>>8))
	result[1] = uint8(payloadSize & 0xFF)
	copy(result[2:], wgPacket[wgDataHeaderSize:])
	return result
}

func (ts *tunSafeState) onRecvPacket(tunSafeType byte, wgPacket []byte) {
	if tunSafeType == tunSafeNormalType {
		if len(wgPacket) >= wgDataHeaderSize && wgPacket[0] == wgDataPrefix {
			copy(ts.recvPrefix, wgPacket[:wgDataPrefixSize])
			binary.Read(
				bytes.NewReader(wgPacket[wgDataPrefixSize:wgDataHeaderSize]),
				binary.LittleEndian,
				&ts.recvCount,
			)
		}
	}
	ts.recvCount++
}

func (ts *tunSafeState) prepareWgPacket(tunSafeType byte, payloadSize int) ([]byte, int, error) {
	switch tunSafeType {
	case tunSafeNormalType:
		return make([]byte, payloadSize), 0, nil
	case tunSafeDataType:
		offset := wgDataHeaderSize
		wgPacket := make([]byte, payloadSize+offset)
		buf := new(bytes.Buffer)
		buf.Grow(wgDataPrefixSize + 8)
		buf.Write(ts.recvPrefix)
		binary.Write(buf, binary.LittleEndian, ts.recvCount)
		copy(wgPacket, buf.Bytes())
		return wgPacket, offset, nil
	default:
		return nil, 0, fmt.Errorf("unknown TunSafe frame type: %d", tunSafeType)
	}
}

func parseTunSafeHeader(header []byte) (byte, int) {
	tunSafeType := header[0] >> 6
	size := (int(header[0])&0x3F)<<8 | int(header[1])
	return tunSafeType, size
}

type frameWriter struct {
	mu      sync.Mutex
	w       io.Writer
	tunsafe *tunSafeState
}

func newFrameWriter(w io.Writer) *frameWriter {
	return &frameWriter{w: w, tunsafe: newTunSafeState()}
}

func (fw *frameWriter) WritePacket(pkt []byte) error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	_, err := fw.w.Write(fw.tunsafe.wgToTunSafe(pkt))
	return err
}

type frameReader struct {
	mu      sync.Mutex
	r       io.Reader
	tunsafe *tunSafeState
}

func newFrameReader(r io.Reader) *frameReader {
	return &frameReader{r: r, tunsafe: newTunSafeState()}
}

func (fr *frameReader) ReadPacket(buf []byte) (int, error) {
	fr.mu.Lock()
	defer fr.mu.Unlock()

	var hdr [2]byte
	if _, err := io.ReadFull(fr.r, hdr[:]); err != nil {
		return 0, err
	}
	tunSafeType, payloadSize := parseTunSafeHeader(hdr[:])
	if payloadSize == 0 || payloadSize > maxTunSafePayload {
		return 0, fmt.Errorf("invalid TunSafe payload size: %d", payloadSize)
	}

	wgPacket, offset, err := fr.tunsafe.prepareWgPacket(tunSafeType, payloadSize)
	if err != nil {
		return 0, err
	}
	if _, err := io.ReadFull(fr.r, wgPacket[offset:]); err != nil {
		return 0, err
	}

	fr.tunsafe.onRecvPacket(tunSafeType, wgPacket)

	if len(wgPacket) > len(buf) {
		return 0, fmt.Errorf("buffer too small: need %d, have %d", len(wgPacket), len(buf))
	}
	copy(buf, wgPacket)
	return len(wgPacket), nil
}

// stealthConn is one TLS connection carrying TunSafe framed WireGuard.
type stealthConn struct {
	tcp      *net.TCPConn
	tls      *tls.Conn
	reader   *frameReader
	writer   *frameWriter
	endpoint *stealthEndpoint
}

type stealthBind struct {
	mu         sync.Mutex
	serverAddr string
	sni        string
	conn       *stealthConn
	closed     bool
}

// NewStealthBind creates a conn.Bind that tunnels WireGuard over TLS to serverAddr (host:port).
func NewStealthBind(serverAddr string, sni string) (conn.Bind, error) {
	host, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid stealth endpoint %q: %w", serverAddr, err)
	}
	if sni == "" {
		sni = generateStealthSNI(host)
	}
	return &stealthBind{serverAddr: serverAddr, sni: sni}, nil
}

func (b *stealthBind) isClosed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed
}

func (b *stealthBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = false
	b.conn = nil
	return []conn.ReceiveFunc{b.makeReceiveFunc()}, port, nil
}

func (b *stealthBind) Close() error {
	b.mu.Lock()
	b.closed = true
	c := b.conn
	b.conn = nil
	b.mu.Unlock()
	if c != nil {
		return c.close()
	}
	return nil
}

func (b *stealthBind) dropConn(c *stealthConn) {
	b.mu.Lock()
	if b.conn == c {
		b.conn = nil
	}
	b.mu.Unlock()
	c.close()
}

func (b *stealthBind) getConn() (*stealthConn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, net.ErrClosed
	}
	if b.conn != nil {
		return b.conn, nil
	}
	c, err := b.dialLocked()
	if err != nil {
		return nil, err
	}
	b.conn = c
	return c, nil
}

func (b *stealthBind) dialLocked() (*stealthConn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	nc, err := dialer.DialContext(context.Background(), "tcp", b.serverAddr)
	if err != nil {
		return nil, fmt.Errorf("TCP dial %s: %w", b.serverAddr, err)
	}
	tcp := nc.(*net.TCPConn)
	tcp.SetNoDelay(true)
	tcp.SetKeepAlive(true)

	tlsConf := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         b.sni,
		MinVersion:         tls.VersionTLS12,
	}
	tlsConn := tls.Client(tcp, tlsConf)
	_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		tlsConn.Close()
		return nil, fmt.Errorf("TLS handshake %s (SNI %s): %w", b.serverAddr, b.sni, err)
	}
	_ = tlsConn.SetDeadline(time.Time{})

	addr, err := netip.ParseAddrPort(b.serverAddr)
	if err != nil {
		tlsConn.Close()
		return nil, fmt.Errorf("stealth endpoint must be an IP:port: %w", err)
	}
	return &stealthConn{
		tcp:      tcp,
		tls:      tlsConn,
		reader:   newFrameReader(tlsConn),
		writer:   newFrameWriter(tlsConn),
		endpoint: &stealthEndpoint{addr: addr},
	}, nil
}

func (c *stealthConn) close() error {
	if c.tls != nil {
		_ = c.tls.Close()
	}
	if c.tcp != nil {
		return c.tcp.Close()
	}
	return nil
}

func (b *stealthBind) makeReceiveFunc() conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			c, err := b.getConn()
			if err != nil {
				if b.isClosed() {
					return 0, net.ErrClosed
				}
				time.Sleep(500 * time.Millisecond)
				continue
			}
			n, err := c.reader.ReadPacket(packets[0])
			if err != nil {
				b.dropConn(c)
				if b.isClosed() {
					return 0, net.ErrClosed
				}
				time.Sleep(500 * time.Millisecond)
				continue
			}
			sizes[0] = n
			eps[0] = c.endpoint
			return 1, nil
		}
	}
}

func (b *stealthBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		c, err := b.getConn()
		if err != nil {
			lastErr = err
			time.Sleep(200 * time.Millisecond)
			continue
		}
		failed := false
		for _, buf := range bufs {
			if err := c.writer.WritePacket(buf); err != nil {
				lastErr = err
				b.dropConn(c)
				failed = true
				break
			}
		}
		if !failed {
			return nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("stealth send failed")
	}
	return lastErr
}

func (b *stealthBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &stealthEndpoint{addr: addr}, nil
}

func (b *stealthBind) BatchSize() int { return 1 }

func (b *stealthBind) SetMark(mark uint32) error { return nil }

type stealthEndpoint struct {
	addr netip.AddrPort
}

func (e *stealthEndpoint) ClearSrc()           {}
func (e *stealthEndpoint) SrcToString() string { return "" }
func (e *stealthEndpoint) DstToString() string { return e.addr.String() }
func (e *stealthEndpoint) DstIP() netip.Addr   { return e.addr.Addr() }
func (e *stealthEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e *stealthEndpoint) DstToBytes() []byte {
	b, _ := e.addr.MarshalBinary()
	return b
}

// Proton's SNI domain list (real domains that look like normal HTTPS traffic).
var stealthSNIDomains = []string{
	"accounts.google.com",
	"android.googleapis.com",
	"api.amazon.com",
	"api.ipify.org",
	"cdn.ampproject.org",
	"cdn.cookielaw.org",
	"client.wns.windows.com",
	"cloudflare.com",
	"cloudflare-dns.com",
	"connectivitycheck.gstatic.com",
	"dl.google.com",
	"dns.google",
	"edge.microsoft.com",
	"fonts.googleapis.com",
	"fonts.gstatic.com",
	"github.com",
	"graph.microsoft.com",
	"login.live.com",
	"login.microsoftonline.com",
	"outlook.office365.com",
	"play.googleapis.com",
	"raw.githubusercontent.com",
	"s3.amazonaws.com",
	"safebrowsing.googleapis.com",
	"ssl.gstatic.com",
	"update.googleapis.com",
	"www.googleapis.com",
	"www.gstatic.com",
	"www.msftconnecttest.com",
}

func generateStealthSNI(host string) string {
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is4() {
		return stealthSNIDomains[0]
	}
	ip := addr.As4()
	idx := (int(ip[2])*256 + int(ip[3])) % len(stealthSNIDomains)
	return stealthSNIDomains[idx]
}
