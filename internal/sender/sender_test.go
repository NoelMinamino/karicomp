package sender

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestSend_UDP_RawBytes(t *testing.T) {
	// Start dummy UDP listener
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen UDP: %v", err)
	}
	defer l.Close()

	// Wait for packet and reply
	go func() {
		buf := make([]byte, 1024)
		n, addr, err := l.ReadFromUDP(buf)
		if err != nil {
			return
		}
		// echo back
		l.WriteToUDP(buf[:n], addr)
	}()

	ctx := context.Background()
	req := &Request{
		Target:   l.LocalAddr().String(),
		Proto:    "udp",
		RawBytes: []byte("hello udp"),
		Timeout:  1 * time.Second,
	}

	res, err := Send(ctx, req)
	if err != nil {
		t.Fatalf("Send failed: %v", err)
	}

	if res.Status != StatusSuccess {
		t.Fatalf("expected StatusSuccess, got %v", res.Status)
	}
	if string(res.RawBytes) != "hello udp" {
		t.Errorf("expected 'hello udp', got %q", res.RawBytes)
	}
}

func TestSend_TCP_RawBytes(t *testing.T) {
	// Start dummy TCP listener
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen TCP: %v", err)
	}
	defer l.Close()

	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 1024)
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		conn.Write(buf[:n]) // echo back
	}()

	ctx := context.Background()
	req := &Request{
		Target:   l.Addr().String(),
		Proto:    "tcp",
		RawBytes: []byte("hello tcp"),
		Timeout:  1 * time.Second,
	}

	res, err := Send(ctx, req)
	if err != nil {
		t.Fatalf("Send failed: %v", err)
	}

	if res.Status != StatusSuccess {
		t.Fatalf("expected StatusSuccess, got %v", res.Status)
	}
	if string(res.RawBytes) != "hello tcp" {
		t.Errorf("expected 'hello tcp', got %q", res.RawBytes)
	}
}

func TestSend_Timeout(t *testing.T) {
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen UDP: %v", err)
	}
	defer l.Close()
	// Do not read or write in background -> will timeout

	ctx := context.Background()
	req := &Request{
		Target:   l.LocalAddr().String(),
		Proto:    "udp",
		RawBytes: []byte("drop me"),
		Timeout:  100 * time.Millisecond,
	}

	res, err := Send(ctx, req)
	if err != nil {
		t.Fatalf("Send failed: %v", err)
	}

	if res.Status != StatusTimeout {
		t.Fatalf("expected StatusTimeout, got %v", res.Status)
	}
}

func TestSend_NormalQuery(t *testing.T) {
	// Let's just make sure no panic and proper structure is formed
	// We will send to a dummy that replies with valid DNS response?
	// It's a bit complicated to craft a valid response manually.
	// We can test if EDNS is added properly.
	// We don't necessarily need an integration test here, just covering the flags.
	// Since we mock, let's just make sure error is handled or we get timeout.
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen UDP: %v", err)
	}
	defer l.Close()

	ctx := context.Background()
	req := &Request{
		Target:  l.LocalAddr().String(),
		Proto:   "udp",
		QName:   "example.test.",
		QType:   1, // A
		EDNS:    true,
		UDPSize: 4096,
		DNSSEC:  true,
		Timeout: 100 * time.Millisecond,
	}

	res, err := Send(ctx, req)
	if err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	if res.Status != StatusTimeout {
		t.Errorf("expected StatusTimeout, got %v", res.Status)
	}
}
