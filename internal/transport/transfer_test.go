package transport

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestTransfer(t *testing.T) {
	// Create a dummy SOA record
	soa, _ := dns.NewRR("example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024010101 7200 3600 1209600 3600")

	// Create an A record
	aRec, _ := dns.NewRR("test.example.com. 300 IN A 192.0.2.1")

	tests := []struct {
		name          string
		sendMessages  func(conn net.Conn) // Server-side function to send messages
		wantStatus    ResultStatus
		wantMsgCount  int
		wantTotalRR   int
		expectTimeout bool
	}{
		{
			name: "Single message with SOA only (IXFR no changes)",
			sendMessages: func(conn net.Conn) {
				msg := new(dns.Msg)
				msg.SetReply(new(dns.Msg).SetQuestion("example.com.", dns.TypeIXFR))
				msg.Answer = append(msg.Answer, soa)
				b, _ := msg.Pack()
				_ = writeTCP(conn, b)
			},
			wantStatus:   StatusSuccess,
			wantMsgCount: 1,
			wantTotalRR:  1,
		},
		{
			name: "Multiple messages ending with SOA as the only RR in the last msg",
			sendMessages: func(conn net.Conn) {
				// Msg 1: SOA + A
				msg1 := new(dns.Msg)
				msg1.SetReply(new(dns.Msg).SetQuestion("example.com.", dns.TypeAXFR))
				msg1.Answer = append(msg1.Answer, soa, aRec)
				b1, _ := msg1.Pack()
				_ = writeTCP(conn, b1)

				// Msg 2: SOA
				msg2 := new(dns.Msg)
				msg2.SetReply(new(dns.Msg).SetQuestion("example.com.", dns.TypeAXFR))
				msg2.Answer = append(msg2.Answer, soa)
				b2, _ := msg2.Pack()
				_ = writeTCP(conn, b2)
			},
			wantStatus:   StatusSuccess,
			wantMsgCount: 2,
			wantTotalRR:  3,
		},
		{
			name: "Multiple messages ending with SOA at the end of multiple RRs",
			sendMessages: func(conn net.Conn) {
				// Msg 1: SOA
				msg1 := new(dns.Msg)
				msg1.SetReply(new(dns.Msg).SetQuestion("example.com.", dns.TypeAXFR))
				msg1.Answer = append(msg1.Answer, soa)
				b1, _ := msg1.Pack()
				_ = writeTCP(conn, b1)

				// Msg 2: A + SOA (SOA is at the end)
				msg2 := new(dns.Msg)
				msg2.SetReply(new(dns.Msg).SetQuestion("example.com.", dns.TypeAXFR))
				msg2.Answer = append(msg2.Answer, aRec, soa)
				b2, _ := msg2.Pack()
				_ = writeTCP(conn, b2)
			},
			wantStatus:   StatusSuccess,
			wantMsgCount: 2,
			wantTotalRR:  3,
		},
		{
			name: "Idle timeout between messages",
			sendMessages: func(conn net.Conn) {
				// Msg 1: SOA
				msg1 := new(dns.Msg)
				msg1.SetReply(new(dns.Msg).SetQuestion("example.com.", dns.TypeAXFR))
				msg1.Answer = append(msg1.Answer, soa)
				b1, _ := msg1.Pack()
				_ = writeTCP(conn, b1)

				// Wait longer than the timeout
				time.Sleep(200 * time.Millisecond)

				// Msg 2: SOA (won't be received because client will timeout)
				msg2 := new(dns.Msg)
				msg2.SetReply(new(dns.Msg).SetQuestion("example.com.", dns.TypeAXFR))
				msg2.Answer = append(msg2.Answer, soa)
				b2, _ := msg2.Pack()
				_ = writeTCP(conn, b2)
			},
			wantStatus:    StatusTimeout,
			wantMsgCount:  1, // Only received the first one
			wantTotalRR:   1,
			expectTimeout: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Start a dummy TCP server
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("failed to start listener: %v", err)
			}
			defer listener.Close()

			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()

				// Read the query
				b := make([]byte, 2)
				conn.Read(b)
				l := int(b[0])<<8 | int(b[1])
				buf := make([]byte, l)
				conn.Read(buf)

				// Send responses based on the test case
				tt.sendMessages(conn)
			}()

			query := new(dns.Msg)
			if tt.name == "Single message with SOA only (IXFR no changes)" {
				query.SetQuestion("example.com.", dns.TypeIXFR)
				query.Ns = append(query.Ns, soa)
			} else {
				query.SetQuestion("example.com.", dns.TypeAXFR)
			}

			timeout := 100 * time.Millisecond
			ctx := context.Background()

			res, err := Transfer(ctx, listener.Addr().String(), timeout, query)
			if err != nil {
				t.Fatalf("Transfer failed: %v", err)
			}

			if res.Status != tt.wantStatus {
				t.Errorf("got status %v, want %v. Error: %v", res.Status, tt.wantStatus, res.Error)
			}

			if res.MessageCount != tt.wantMsgCount {
				t.Errorf("got %d messages, want %d", res.MessageCount, tt.wantMsgCount)
			}

			totalRR := 0
			for _, m := range res.Messages {
				totalRR += len(m.Answer)
			}
			if totalRR != tt.wantTotalRR {
				t.Errorf("got %d total RRs, want %d", totalRR, tt.wantTotalRR)
			}
		})
	}
}

func writeTCP(conn net.Conn, b []byte) error {
	l := make([]byte, 2)
	l[0] = byte(len(b) >> 8)
	l[1] = byte(len(b))
	if _, err := conn.Write(l); err != nil {
		return err
	}
	_, err := conn.Write(b)
	return err
}
