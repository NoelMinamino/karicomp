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

	checkContains := func(sectionName string, containsList []testcase.AnswerContainsDef, rrs []dns.RR) {
		for i, ac := range containsList {
			found := false
			targetType := dns.StringToType[strings.ToUpper(ac.Type)]
			targetName := ""
			if ac.Name != "" {
				targetName = dns.Fqdn(ac.Name)
			}

			for _, rr := range rrs {
				if rr.Header().Rrtype != targetType {
					continue
				}
				if targetName != "" && !strings.EqualFold(rr.Header().Name, targetName) {
					continue
				}

				if ac.TypeCovered != "" {
					rrsig, ok := rr.(*dns.RRSIG)
					if !ok {
						continue
					}
					expectedTypeCovered := dns.StringToType[strings.ToUpper(ac.TypeCovered)]
					if rrsig.TypeCovered != expectedTypeCovered {
						continue
					}
				}

				if ac.DnskeyProtocol != nil {
					dnskey, ok := rr.(*dns.DNSKEY)
					if !ok {
						continue
					}
					if dnskey.Protocol != *ac.DnskeyProtocol {
						continue
					}
				}

				// Compare RData if requested
				if ac.RData != "" {
					headerStr := rr.Header().String()
					fullStr := rr.String()
					rdataStr := strings.TrimSpace(strings.TrimPrefix(fullStr, headerStr))
					
					if len(rdataStr) == len(fullStr) {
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
				failedFields = append(failedFields, fmt.Sprintf("%s_contains[%d]: no matching record found for type=%s name=%s", sectionName, i, ac.Type, ac.Name))
			}
		}
	}

	checkContains("answer", exp.AnswerContains, resp.Msg.Answer)
	checkContains("authority", exp.AuthorityContains, resp.Msg.Ns)

	if exp.NSEC3Constraints != nil {
		foundNSEC3 := false
		for _, rr := range append(resp.Msg.Answer, resp.Msg.Ns...) {
			var iterations uint16
			var saltLength uint8
			var hashAlg uint8

			switch rec := rr.(type) {
			case *dns.NSEC3:
				iterations = rec.Iterations
				saltLength = rec.SaltLength
				hashAlg = rec.Hash
				foundNSEC3 = true
			case *dns.NSEC3PARAM:
				iterations = rec.Iterations
				saltLength = rec.SaltLength
				hashAlg = rec.Hash
				foundNSEC3 = true
			default:
				continue
			}

			if foundNSEC3 {
				if exp.NSEC3Constraints.MaxIterations != nil && iterations > *exp.NSEC3Constraints.MaxIterations {
					pass = false
					failedFields = append(failedFields, fmt.Sprintf("NSEC3/NSEC3PARAM Iterations=%d exceeds max %d", iterations, *exp.NSEC3Constraints.MaxIterations))
				}
				if exp.NSEC3Constraints.MaxSaltLength != nil && saltLength > *exp.NSEC3Constraints.MaxSaltLength {
					pass = false
					failedFields = append(failedFields, fmt.Sprintf("NSEC3/NSEC3PARAM SaltLength=%d exceeds max %d", saltLength, *exp.NSEC3Constraints.MaxSaltLength))
				}
				if exp.NSEC3Constraints.HashAlgorithm != nil && hashAlg != *exp.NSEC3Constraints.HashAlgorithm {
					pass = false
					failedFields = append(failedFields, fmt.Sprintf("NSEC3/NSEC3PARAM HashAlgorithm=%d differs from expected %d", hashAlg, *exp.NSEC3Constraints.HashAlgorithm))
				}
				break
			}
		}
		if !foundNSEC3 {
			pass = false
			failedFields = append(failedFields, "NSEC3 or NSEC3PARAM record not found for constraints evaluation")
		}
	}

	return pass, failedFields
}
