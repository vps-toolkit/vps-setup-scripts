package main

import (
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/net/netutil"
	"golang.org/x/net/websocket"
)

const (
	packetLimit      = 2048
	connectionLimit  = 24
	handshakeTimeout = 8 * time.Second
	readTimeout      = 3 * time.Minute
	writeTimeout     = 8 * time.Second
	dialTimeout      = time.Second
	wgAddr           = "127.0.0.1:443"
	xrayAddr         = "127.0.0.1:31833"
)

var invalid = errors.New("invalid relay configuration or frame")

func loadTLS(ip string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair("server.crt", "server.key")
	if err != nil {
		return nil, invalid
	}
	ca, err := os.ReadFile("ca.crt")
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, invalid
	}
	raw, err := os.ReadFile("client.crt")
	if err != nil {
		return nil, invalid
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, invalid
	}
	pinned, err := x509.ParseCertificate(block.Bytes)
	if err != nil || pinned.IsCA {
		return nil, invalid
	}
	if _, err := pinned.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, invalid
	}
	intermediates := x509.NewCertPool()
	for _, der := range cert.Certificate[1:] {
		intermediate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, invalid
		}
		intermediates.AddCert(intermediate)
	}
	if _, err := cert.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: ip}); err != nil {
		return nil, invalid
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{cert},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              roots,
		SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, pinned.Raw) {
				return invalid
			}
			return nil
		},
	}, nil
}

func parseID(raw []byte) ([16]byte, error) {
	var id [16]byte
	value := strings.TrimSuffix(string(raw), "\n")
	if len(value) != 36 || value[8] != '-' || value[13] != '-' ||
		value[18] != '-' || value[23] != '-' || strings.ContainsAny(value, "ABCDEF") {
		return id, invalid
	}
	if n, err := hex.Decode(id[:], []byte(strings.ReplaceAll(value, "-", ""))); err != nil ||
		n != len(id) || id[6]>>4 != 4 || id[8]>>6 != 2 {
		return id, invalid
	}
	return id, nil
}

func vlessHeader(r io.Reader, id [16]byte) ([26]byte, error) {
	var header [26]byte
	target := []byte{0, 2, 51828 >> 8, 51828 & 255, 1, 10, 77, 44, 2}
	if _, err := io.ReadFull(r, header[:]); err != nil ||
		header[0] != 0 || subtle.ConstantTimeCompare(header[1:17], id[:]) != 1 ||
		!bytes.Equal(header[17:], target) {
		return header, invalid
	}
	return header, nil
}

func writeAll(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}

type datagrams interface {
	net.Conn
	readPacket([]byte) (int, error)
	writePacket([]byte) error
}

type websocketPackets struct{ *websocket.Conn }

var binaryPacket = websocket.Codec{
	Unmarshal: func(frame []byte, kind byte, out any) error {
		p := out.(*[]byte)
		if kind != websocket.BinaryFrame || len(frame) == 0 || len(frame) > len(*p) {
			return invalid
		}
		*p = (*p)[:copy(*p, frame)]
		return nil
	},
}

func (ws websocketPackets) readPacket(p []byte) (int, error) {
	err := binaryPacket.Receive(ws.Conn, &p)
	return len(p), err
}

func (ws websocketPackets) writePacket(p []byte) error {
	return websocket.Message.Send(ws.Conn, p)
}

type vlessPackets struct{ net.Conn }

func (c vlessPackets) readPacket(p []byte) (int, error) {
	var header [2]byte
	if _, err := io.ReadFull(c, header[:]); err != nil {
		return 0, err
	}
	size := int(binary.BigEndian.Uint16(header[:]))
	if size == 0 || size > len(p) {
		return 0, invalid
	}
	return io.ReadFull(c, p[:size])
}

func (c vlessPackets) writePacket(p []byte) error {
	var frame [2 + packetLimit]byte
	binary.BigEndian.PutUint16(frame[:2], uint16(len(p)))
	n := copy(frame[2:], p)
	return writeAll(c, frame[:2+n])
}

func datagramRelay(client datagrams, address string) {
	udp, err := net.DialTimeout("udp4", address, dialTimeout)
	if err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer func() {
			close(done)
			client.SetReadDeadline(time.Now())
		}()
		var buffer [packetLimit + 1]byte
		for {
			n, err := udp.Read(buffer[:])
			if err != nil {
				return
			}
			if n == 0 || n > packetLimit {
				continue
			}
			client.SetWriteDeadline(time.Now().Add(writeTimeout))
			if client.writePacket(buffer[:n]) != nil {
				return
			}
		}
	}()
	defer func() {
		udp.Close()
		client.SetWriteDeadline(time.Now())
		<-done
	}()
	var buffer [packetLimit]byte
	for {
		client.SetReadDeadline(time.Now().Add(readTimeout))
		select {
		case <-done:
			return
		default:
		}
		n, err := client.readPacket(buffer[:])
		if err != nil {
			return
		}
		udp.SetWriteDeadline(time.Now().Add(writeTimeout))
		if writeAll(udp, buffer[:n]) != nil {
			return
		}
	}
}

func copyStream(dst, src net.Conn) {
	var buf [32 * 1024]byte
	for {
		src.SetReadDeadline(time.Now().Add(readTimeout))
		n, err := src.Read(buf[:])
		if n > 0 {
			dst.SetWriteDeadline(time.Now().Add(writeTimeout))
			if writeAll(dst, buf[:n]) != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func vlessRelay(raw net.Conn, cfg *tls.Config, id [16]byte, direct bool, address string) {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(handshakeTimeout))
	client := tls.Server(raw, cfg)
	if client.Handshake() != nil {
		return
	}
	header, err := vlessHeader(client, id)
	if err != nil {
		return
	}
	if direct {
		if writeAll(client, []byte{0, 0}) == nil {
			datagramRelay(vlessPackets{client}, address)
		}
		return
	}
	backend, err := net.DialTimeout("tcp4", address, dialTimeout)
	if err != nil {
		return
	}
	defer backend.Close()
	backend.SetWriteDeadline(time.Now().Add(writeTimeout))
	if writeAll(backend, header[:]) != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer backend.Close()
		copyStream(backend, client)
	}()
	copyStream(client, backend)
	raw.Close()
	<-done
}

func wssServer(cfg *tls.Config, ip, address string) *http.Server {
	cfg = cfg.Clone()
	cfg.NextProtos = []string{"http/1.1"}
	handler := websocket.Server{
		Handshake: func(_ *websocket.Config, req *http.Request) error {
			if req.Method != http.MethodGet || req.Header.Get("Origin") != "https://"+ip {
				return invalid
			}
			return nil
		},
		Handler: func(ws *websocket.Conn) {
			ws.MaxPayloadBytes = packetLimit
			ws.SetWriteDeadline(time.Now().Add(writeTimeout))
			defer ws.SetWriteDeadline(time.Now())
			datagramRelay(websocketPackets{ws}, address)
		},
	}
	return &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/wg" || r.URL.RawQuery != "" {
				http.NotFound(w, r)
				return
			}
			handler.ServeHTTP(w, r)
		}),
		TLSConfig: cfg, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ReadHeaderTimeout: handshakeTimeout, WriteTimeout: writeTimeout, IdleTimeout: writeTimeout,
		MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0),
	}
}

func listen(ip, port string) (net.Listener, error) {
	l, err := net.Listen("tcp4", net.JoinHostPort(ip, port))
	if err != nil {
		return nil, err
	}
	return netutil.LimitListener(l, connectionLimit), nil
}

func run(args []string) error {
	if len(args) < 1 || len(args) > 2 || (len(args) == 2 && args[1] != "direct") {
		return errors.New("usage: relay-linux IPv4 [direct]")
	}
	ip, err := netip.ParseAddr(args[0])
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
		return errors.New("expected a unicast IPv4 address")
	}
	cfg, err := loadTLS(ip.String())
	if err != nil {
		return errors.New("invalid TLS files or server IPv4 SAN")
	}
	raw, err := os.ReadFile("vless.id")
	if err != nil {
		return errors.New("cannot read vless.id")
	}
	id, err := parseID(raw)
	if err != nil {
		return errors.New("invalid VLESS UUIDv4")
	}
	wss, err := listen(ip.String(), "443")
	if err != nil {
		return fmt.Errorf("cannot listen on TCP 443: %w", err)
	}
	defer wss.Close()
	vless, err := listen(ip.String(), "80")
	if err != nil {
		return fmt.Errorf("cannot listen on TCP 80: %w", err)
	}
	defer vless.Close()
	direct := len(args) == 2
	address := xrayAddr
	if direct {
		address = wgAddr
	}
	go func() {
		wssServer(cfg, ip.String(), wgAddr).ServeTLS(wss, "", "")
		vless.Close()
	}()
	for {
		conn, err := vless.Accept()
		if err != nil {
			return errors.New("relay listener stopped")
		}
		go vlessRelay(conn, cfg, id, direct, address)
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
