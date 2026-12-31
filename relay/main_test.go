package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func testCertificate(t *testing.T, template, ca *x509.Certificate, signer ed25519.PrivateKey) ([]byte, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if ca == nil {
		ca, signer = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

func testConfigs(t *testing.T) (*tls.Config, *tls.Config, tls.Certificate) {
	t.Helper()
	t.Chdir(t.TempDir())
	template := func(serial int64) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		}
	}
	ca := template(1)
	ca.BasicConstraintsValid, ca.IsCA = true, true
	ca.KeyUsage |= x509.KeyUsageCertSign
	caDER, caKey := testCertificate(t, ca, nil, nil)
	server := template(2)
	server.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	server.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	serverDER, serverKey := testCertificate(t, server, ca, caKey)
	client := template(3)
	client.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	clientDER, clientKey := testCertificate(t, client, ca, caKey)
	client.SerialNumber = big.NewInt(4)
	otherDER, otherKey := testCertificate(t, client, ca, caKey)

	writePEM := func(name, kind string, der []byte) {
		t.Helper()
		if err := os.WriteFile(name, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	writePEM("ca.crt", "CERTIFICATE", caDER)
	writePEM("client.crt", "CERTIFICATE", clientDER)
	writePEM("server.crt", "CERTIFICATE", serverDER)
	writePEM("server.key", "PRIVATE KEY", keyDER)
	serverConfig, err := loadTLS("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	clientConfig := &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: serverConfig.ClientCAs, ServerName: "127.0.0.1",
		Certificates: []tls.Certificate{{Certificate: [][]byte{clientDER}, PrivateKey: clientKey}},
	}
	return serverConfig, clientConfig, tls.Certificate{Certificate: [][]byte{otherDER}, PrivateKey: otherKey}
}

func TestVLESSHeader(t *testing.T) {
	id, err := parseID([]byte("d37b8aa1-1b4e-4e1b-9190-f45895662a01\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"d37b8aa1-1b4e-4E1b-9190-f45895662a01", "d37b8aa1-1b4e-1e1b-9190-f45895662a01",
		"d37b8aa1-1b4e-4e1b-7190-f45895662a01", "d37b8aa1-1b4e-4e1b-9190-f45895662a01\r\n",
	} {
		if _, err := parseID([]byte(bad)); err == nil {
			t.Fatal("accepted invalid UUID")
		}
	}
	header := testHeader(id)
	if got, err := vlessHeader(bytes.NewReader(header), id); err != nil || !bytes.Equal(got[:], header) {
		t.Fatal("valid header was rejected or modified")
	}
	for i := range header {
		modified := bytes.Clone(header)
		modified[i] ^= 1
		if _, err := vlessHeader(bytes.NewReader(modified), id); err == nil {
			t.Fatalf("accepted modified byte %d", i)
		}
	}
}

func testHeader(id [16]byte) []byte {
	header := append([]byte{0}, id[:]...)
	return append(header, 0, 2, 0xca, 0x74, 1, 10, 77, 44, 2)
}

func TestWSSAndPin(t *testing.T) {
	serverConfig, clientConfig, other := testConfigs(t)
	udp := echoUDP(t)
	listener := tcpListener(t)
	server := wssServer(serverConfig, "127.0.0.1", udp)
	t.Cleanup(func() { server.Close() })
	go server.ServeTLS(listener, "", "")
	config, err := websocket.NewConfig("wss://"+listener.Addr().String()+"/wg", "https://127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	config.Dialer = &net.Dialer{Timeout: time.Second}
	config.TlsConfig = clientConfig
	ws, err := websocket.DialConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	ws.SetDeadline(time.Now().Add(time.Second))
	if err := websocket.Message.Send(ws, []byte("binary")); err != nil {
		t.Fatal(err)
	}
	var reply []byte
	if err := websocket.Message.Receive(ws, &reply); err != nil || string(reply) != "binary" {
		t.Fatalf("binary echo failed: %v", err)
	}
	if err := websocket.Message.Send(ws, "text"); err != nil {
		t.Fatal(err)
	}
	if err := websocket.Message.Receive(ws, &reply); err == nil {
		t.Fatal("text frame accepted")
	}

	cases := map[string]*tls.Config{"other certificate": clientConfig.Clone(), "missing certificate": clientConfig.Clone(), "TLS 1.2": clientConfig.Clone()}
	cases["other certificate"].Certificates = []tls.Certificate{other}
	cases["missing certificate"].Certificates = nil
	cases["TLS 1.2"].MinVersion = tls.VersionTLS12
	cases["TLS 1.2"].MaxVersion = tls.VersionTLS12
	for name, rejected := range cases {
		config.TlsConfig = rejected
		if ws, err := websocket.DialConfig(config); err == nil {
			ws.Close()
			t.Fatalf("accepted %s", name)
		}
	}
}

func TestVLESSDirectAndHandoff(t *testing.T) {
	serverConfig, clientConfig, _ := testConfigs(t)
	id, err := parseID([]byte("d37b8aa1-1b4e-4e1b-9190-f45895662a01"))
	if err != nil {
		t.Fatal(err)
	}
	header := testHeader(id)
	for _, direct := range []bool{false, true} {
		var address string
		upstream := make(chan []byte, 1)
		if direct {
			address = echoUDP(t)
		} else {
			backend := tcpListener(t)
			address = backend.Addr().String()
			go func() {
				conn, err := backend.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(time.Second))
				input := make([]byte, len(header)+5)
				_, err = io.ReadFull(conn, input)
				if err == nil {
					upstream <- input
					conn.Write([]byte{0, 0, 0, 3, 5, 6, 7})
				}
			}()
		}
		listener := tcpListener(t)
		go func() {
			if raw, err := listener.Accept(); err == nil {
				vlessRelay(raw, serverConfig, id, direct, address)
			}
		}()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp4", listener.Addr().String(), clientConfig)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(time.Second))
		request := append(bytes.Clone(header), 0, 3, 5, 6, 7)
		if _, err := conn.Write(request); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 7)
		_, err = io.ReadFull(conn, reply)
		conn.Close()
		if err != nil || !bytes.Equal(reply, []byte{0, 0, 0, 3, 5, 6, 7}) {
			t.Fatalf("direct=%v: reply invalid: %v", direct, err)
		}
		if !direct && !bytes.Equal(<-upstream, request) {
			t.Fatal("VLESS request modified during handoff")
		}
	}
}

func tcpListener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func echoUDP(t *testing.T) string {
	t.Helper()
	l, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		var packet [packetLimit]byte
		for {
			n, remote, err := l.ReadFrom(packet[:])
			if err != nil {
				return
			}
			l.WriteTo(packet[:n], remote)
		}
	}()
	return l.LocalAddr().String()
}
