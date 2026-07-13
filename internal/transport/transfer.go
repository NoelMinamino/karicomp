package transport

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type TransferResult struct {
	Status       ResultStatus
	Error        error
	Messages     []*dns.Msg
	RawMessages  [][]byte
	MessageCount int
	TotalRTT     time.Duration
}

// Transfer sends an AXFR or IXFR query over TCP and receives multiple DNS messages
// until the transfer completion condition is met.
//
// The completion condition (RFC 5936 §2.2 / RFC 1995) is:
// - The first RR in the first message's Answer section must be a SOA.
// - The transfer completes when a subsequent RR in the Answer section is a SOA
//   that matches the first SOA.
//
// NOTE regarding SOA equality check:
// RFC 5936 §2.2 states that the closing SOA must have the same NAME, class, and RDATA
// as the opening SOA. For our purposes, we verify that the NAME and the Serial field
// match. Verifying the Serial is the most critical part for IXFR (RFC 1995) to ensure
// the final state is reached. Checking Name + Serial is robust enough to identify the
// closing SOA without doing a deep byte-for-byte RDATA comparison, which might be overkill
// and prone to subtle differences in parsing (though they shouldn't occur).
func Transfer(ctx context.Context, target string, timeout time.Duration, query *dns.Msg) (*TransferResult, error) {
	start := time.Now()
	res := &TransferResult{
		Status: StatusSuccess,
	}

	client := new(dns.Client)
	client.Net = "tcp"
	client.Timeout = timeout

	conn, err := client.Dial(target)
	if err != nil {
		res.Status = StatusError
		res.Error = fmt.Errorf("dial: %w", err)
		return res, nil
	}
	defer conn.Close()

	// Send the query
	conn.SetWriteDeadline(time.Now().Add(timeout))
	if err := conn.WriteMsg(query); err != nil {
		res.Status = StatusError
		res.Error = fmt.Errorf("write: %w", err)
		return res, nil
	}

	var startSOA *dns.SOA

receiveLoop:
	for {
		select {
		case <-ctx.Done():
			res.Status = StatusTimeout // Or Error, but context canceled usually implies timeout overall if we were wrapping it
			res.Error = ctx.Err()
			break receiveLoop
		default:
		}

		// Idle timeout for each message
		conn.SetReadDeadline(time.Now().Add(timeout))
		msg, err := conn.ReadMsg()
		
		if err != nil && err != dns.ErrAuth {
			// Check if it's a timeout
			if netErr, ok := err.(interface{ Timeout() bool }); ok && netErr.Timeout() {
				res.Status = StatusTimeout
				res.Error = fmt.Errorf("read: %w", err)
			} else {
				// For EOF or other connection read errors
				totalRecords := 0
				for _, m := range res.Messages {
					totalRecords += len(m.Answer)
				}
				
				if totalRecords == 1 && startSOA != nil {
					// RFC 1995 §4 no-change case: exactly one SOA.
					// If the server closed the connection (EOF/reset) after sending exactly 1 record,
					// it means there are no changes.
					res.Status = StatusSuccess
					res.Error = nil
					break receiveLoop
				}

				res.Status = StatusError
				res.Error = fmt.Errorf("read: %w", err)
			}
			break receiveLoop
		}

		res.Messages = append(res.Messages, msg)
		res.MessageCount++
		// We don't have the raw bytes directly from conn.ReadMsg, but we can pack it.
		// To accurately simulate RawMessages for logging/debugging:
		b, packErr := msg.Pack()
		if packErr == nil {
			res.RawMessages = append(res.RawMessages, b)
		}

		// Check RCODE for error before expecting SOA (e.g. REFUSED)
		if msg.Rcode != dns.RcodeSuccess {
			// The server refused or failed, so it won't send the zone.
			break receiveLoop
		}

		for i, rr := range msg.Answer {
			if soa, ok := rr.(*dns.SOA); ok {
				if startSOA == nil {
					// This must be the very first RR in the very first message
					if len(res.Messages) == 1 && i == 0 {
						startSOA = soa
						
						// IXFR no-change check: If it's an IXFR query, we check the requested serial.
						// If the server returns a single SOA with the same serial as requested,
						// it means there are no changes.
						if len(query.Question) > 0 && query.Question[0].Qtype == dns.TypeIXFR {
							if len(query.Ns) > 0 {
								if qSoa, ok := query.Ns[0].(*dns.SOA); ok {
									if soa.Serial == qSoa.Serial {
										res.Status = StatusSuccess
										res.Error = nil
										break receiveLoop
									}
								}
							}
						}
					}
				} else {
					// We already have a start SOA. Check if this is the closing SOA.
					if strings.EqualFold(soa.Hdr.Name, startSOA.Hdr.Name) && soa.Serial == startSOA.Serial {
						break receiveLoop
					}
				}
			}
		}
	}

	res.TotalRTT = time.Since(start)
	return res, nil
}
