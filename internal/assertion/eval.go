package assertion

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"
	"github.com/NoelMinamino/karicomp/internal/testcase"
	"github.com/NoelMinamino/karicomp/internal/transport"
)

type Result struct {
	Pass         bool
	Severity     testcase.Severity
	FailedFields []string
}

func Evaluate(c testcase.Case, resp *transport.Response) Result {
	res := Result{
		Pass:     true,
		Severity: c.Severity,
	}

	if resp.Status == transport.StatusError || resp.Status == transport.StatusTimeout {
		// Can't evaluate details if we don't have a response, unless the test expects a timeout, which is out of scope for now.
		res.Pass = false
		res.FailedFields = append(res.FailedFields, fmt.Sprintf("expected successful response, got status: %v, err: %v", resp.Status, resp.Error))
		return res
	}

	if resp.Msg == nil {
		res.Pass = false
		res.FailedFields = append(res.FailedFields, fmt.Sprintf("expected decodable DNS message, got decode error: %v", resp.DecodeError))
		return res
	}

	if len(c.Expect.AnyOf) > 0 {
		anyPassed := false
		var allFailures []string
		for i, anyExp := range c.Expect.AnyOf {
			pass, failFields := evaluateSingle(&anyExp, resp)
			if pass {
				anyPassed = true
				break
			} else {
				for _, f := range failFields {
					allFailures = append(allFailures, fmt.Sprintf("any_of[%d] failed: %s", i, f))
				}
			}
		}
		if !anyPassed {
			res.Pass = false
			res.FailedFields = append(res.FailedFields, "none of the any_of conditions matched")
			res.FailedFields = append(res.FailedFields, allFailures...)
		}
		return res
	}

	if len(c.Expect.NoneOf) > 0 {
		for i, noneExp := range c.Expect.NoneOf {
			pass, _ := evaluateSingle(&noneExp, resp)
			if pass {
				res.Pass = false
				res.FailedFields = append(res.FailedFields, fmt.Sprintf("none_of[%d] matched unexpectedly", i))
				return res
			}
		}
		return res
	}

	pass, failFields := evaluateSingle(&c.Expect, resp)
	res.Pass = pass
	res.FailedFields = failFields

	return res
}

func evaluateSingle(exp *testcase.ExpectDef, resp *transport.Response) (bool, []string) {
	pass := true
	var failedFields []string

	if exp.RCode != "" {
		expectedRcodeStr := strings.ToUpper(exp.RCode)
		expectedRcode, ok := dns.StringToRcode[expectedRcodeStr]
		
		// fallback for BADVERS since miekg/dns might not have it in StringToRcode
		if !ok && expectedRcodeStr == "BADVERS" {
			expectedRcode = dns.RcodeBadVers
			ok = true
		}
		
		if !ok || expectedRcode != resp.Msg.Rcode {
			actualRcodeStr := dns.RcodeToString[resp.Msg.Rcode]
			if actualRcodeStr == "" {
				actualRcodeStr = fmt.Sprintf("%d", resp.Msg.Rcode)
			}
			pass = false
			failedFields = append(failedFields, fmt.Sprintf("expected rcode=%s, got=%s (value: %d)", expectedRcodeStr, actualRcodeStr, resp.Msg.Rcode))
		}
	}

	if exp.TsigVerified != nil {
		expectedStatus := "OK"
		if !*exp.TsigVerified {
			// Not explicitly checked in current requirements, but keeping it generic
			pass = false
			failedFields = append(failedFields, fmt.Sprintf("expected tsig_verified=false, not implemented"))
		} else {
			if resp.TsigStatus != expectedStatus {
				pass = false
				failedFields = append(failedFields, fmt.Sprintf("expected tsig_verified=true (status OK), got=%s", resp.TsigStatus))
			}
		}
	}

	if exp.Flags != nil {
		flags := exp.Flags
		checkFlag := func(name string, expected *bool, actual bool) {
			if expected != nil && *expected != actual {
				pass = false
				failedFields = append(failedFields, fmt.Sprintf("expected %s=%v, got=%v", name, *expected, actual))
			}
		}
		checkFlag("qr", flags["qr"], resp.Msg.Response)
		checkFlag("aa", flags["aa"], resp.Msg.Authoritative)
		checkFlag("tc", flags["tc"], resp.Msg.Truncated)
		checkFlag("rd", flags["rd"], resp.Msg.RecursionDesired)
		checkFlag("ra", flags["ra"], resp.Msg.RecursionAvailable)
		checkFlag("ad", flags["ad"], resp.Msg.AuthenticatedData)
		checkFlag("cd", flags["cd"], resp.Msg.CheckingDisabled)
	}

	if exp.EDNSPresent != nil {
		opt := resp.Msg.IsEdns0()
		hasEdns := opt != nil
		if *exp.EDNSPresent != hasEdns {
			pass = false
			failedFields = append(failedFields, fmt.Sprintf("expected edns_present=%v, got=%v", *exp.EDNSPresent, hasEdns))
		}
	}

	for i, ac := range exp.AnswerContains {
		found := false
		targetType := dns.StringToType[strings.ToUpper(ac.Type)]
		targetName := ""
		if ac.Name != "" {
			targetName = dns.Fqdn(ac.Name)
		}

		for _, rr := range resp.Msg.Answer {
			if rr.Header().Rrtype != targetType {
				continue
			}
			if targetName != "" && !strings.EqualFold(rr.Header().Name, targetName) {
				continue
			}
			
			// Compare RData if requested
			if ac.RData != "" {
				// miekg/dns provides String() which outputs the whole RR like "example.com. 3600 IN A 127.0.0.1"
				// For extracting just the RData, we can split by tab/space or utilize string formatting.
				// A simpler approach that satisfies exact case-insensitive match on normalized representation:
				// First split off the header part to isolate RData.
				headerStr := rr.Header().String()
				fullStr := rr.String()
				// The RData is typically everything after the header string in the String() representation
				// if we trim prefixes correctly. Alternatively, many RRs format as <Header>\t<Rdata>.
				// Let's do a reliable prefix trim if possible, or just split.
				rdataStr := strings.TrimSpace(strings.TrimPrefix(fullStr, headerStr))
				
				// Handle some cases where rr.String() doesn't perfectly prefix-match rr.Header().String() due to formatting differences
				if len(rdataStr) == len(fullStr) {
					// Fallback: split by fields. Typically: NAME TTL CLASS TYPE RDATA...
					fields := strings.Fields(fullStr)
					if len(fields) > 4 {
						rdataStr = strings.Join(fields[4:], " ")
					}
				}

				if !strings.EqualFold(rdataStr, ac.RData) {
					continue
				}
			}

			found = true
			break
		}

		if !found {
			pass = false
			failedFields = append(failedFields, fmt.Sprintf("answer_contains[%d]: no matching record found for type=%s name=%s rdata=%s", i, ac.Type, ac.Name, ac.RData))
		}
	}

	return pass, failedFields
}
