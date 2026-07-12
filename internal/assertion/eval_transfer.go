package assertion

import (
	"fmt"

	"github.com/miekg/dns"
	"github.com/NoelMinamino/karicomp/internal/testcase"
	"github.com/NoelMinamino/karicomp/internal/transport"
)

// EvaluateTransfer validates a zone transfer session against the expectations defined in the test case.
func EvaluateTransfer(c testcase.Case, res *transport.TransferResult) Result {
	r := Result{
		Pass: true,
	}

	if res.Status == transport.StatusError {
		r.Pass = false
		r.FailedFields = append(r.FailedFields, fmt.Sprintf("transfer failed: %v", res.Error))
		return r
	} else if res.Status == transport.StatusTimeout {
		r.Pass = false
		r.FailedFields = append(r.FailedFields, fmt.Sprintf("transfer timed out: %v", res.Error))
		return r
	}

	if len(res.Messages) == 0 {
		r.Pass = false
		r.FailedFields = append(r.FailedFields, "no messages received in transfer")
		return r
	}
	
	// Check standard Expect if present
	if c.Expect.RCode != "" {
		firstMsgRcode := dns.RcodeToString[res.Messages[0].Rcode]
		if firstMsgRcode != c.Expect.RCode {
			r.Pass = false
			r.FailedFields = append(r.FailedFields, fmt.Sprintf("expected rcode=%s, got=%s (value: %d)", c.Expect.RCode, firstMsgRcode, res.Messages[0].Rcode))
		}
	}

	exp := c.TransferExpect
	if exp == nil {
		// Nothing to evaluate
		return r
	}

	if exp.StartsWithSOA != nil {
		firstMsg := res.Messages[0]
		isSOA := false
		if len(firstMsg.Answer) > 0 {
			if _, ok := firstMsg.Answer[0].(*dns.SOA); ok {
				isSOA = true
			}
		}
		if isSOA != *exp.StartsWithSOA {
			r.Pass = false
			r.FailedFields = append(r.FailedFields, fmt.Sprintf("expected starts_with_soa=%v, got=%v", *exp.StartsWithSOA, isSOA))
		}
	}

	if exp.EndsWithSOA != nil {
		lastMsg := res.Messages[len(res.Messages)-1]
		isSOA := false
		if len(lastMsg.Answer) > 0 {
			if _, ok := lastMsg.Answer[len(lastMsg.Answer)-1].(*dns.SOA); ok {
				isSOA = true
			}
		}
		if isSOA != *exp.EndsWithSOA {
			r.Pass = false
			r.FailedFields = append(r.FailedFields, fmt.Sprintf("expected ends_with_soa=%v, got=%v", *exp.EndsWithSOA, isSOA))
		}
	}

	if exp.SOASerialMatches != nil {
		var firstSOA, lastSOA *dns.SOA
		// find first SOA in first message
		if len(res.Messages) > 0 {
			for _, rr := range res.Messages[0].Answer {
				if soa, ok := rr.(*dns.SOA); ok {
					firstSOA = soa
					break
				}
			}
		}
		// find last SOA in last message
		if len(res.Messages) > 0 {
			lastMsg := res.Messages[len(res.Messages)-1]
			for i := len(lastMsg.Answer) - 1; i >= 0; i-- {
				if soa, ok := lastMsg.Answer[i].(*dns.SOA); ok {
					lastSOA = soa
					break
				}
			}
		}

		matches := false
		if firstSOA != nil && lastSOA != nil {
			matches = firstSOA.Serial == lastSOA.Serial
		}

		if matches != *exp.SOASerialMatches {
			r.Pass = false
			r.FailedFields = append(r.FailedFields, fmt.Sprintf("expected soa_serial_matches=%v, got=%v (first=%v, last=%v)", *exp.SOASerialMatches, matches, firstSOA != nil, lastSOA != nil))
		}
	}

	if exp.MinMessageCount != nil {
		if res.MessageCount < *exp.MinMessageCount {
			r.Pass = false
			r.FailedFields = append(r.FailedFields, fmt.Sprintf("expected min_message_count=%d, got=%d", *exp.MinMessageCount, res.MessageCount))
		}
	}

	if exp.MessageCountExact != nil {
		if res.MessageCount != *exp.MessageCountExact {
			r.Pass = false
			r.FailedFields = append(r.FailedFields, fmt.Sprintf("expected message_count_exact=%d, got=%d", *exp.MessageCountExact, res.MessageCount))
		}
	}

	if exp.RecordCountExact != nil {
		totalRR := 0
		for _, m := range res.Messages {
			totalRR += len(m.Answer)
		}
		if totalRR != *exp.RecordCountExact {
			r.Pass = false
			r.FailedFields = append(r.FailedFields, fmt.Sprintf("expected record_count_exact=%d, got=%d", *exp.RecordCountExact, totalRR))
		}
	}

	return r
}
