package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/NoelMinamino/karicomp/internal/assertion"
	builder "github.com/NoelMinamino/karicomp/internal/builder/normal"
	"github.com/NoelMinamino/karicomp/internal/sender"
	"github.com/NoelMinamino/karicomp/internal/testcase"
	"github.com/NoelMinamino/karicomp/internal/transport"
)

func runRunCmd(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	target := fs.String("target", "", "Target host:port (required)")
	casesDir := fs.String("cases", "", "Test cases directory (required)")
	wireTmplDir := fs.String("wire-templates", "testdata/wire-templates", "Directory for hex_template files")
	timeoutStr := fs.String("timeout", "2s", "Timeout duration")
	
	// Parse variables
	varMap := make(map[string]string)
	fs.Func("var", "Variable for template substitution (key=value format, can be specified multiple times)", func(s string) error {
		parts := strings.SplitN(s, "=", 2)
		if len(parts) != 2 {
			return fmt.Errorf("invalid var format, expected key=value: %s", s)
		}
		varMap[parts[0]] = parts[1]
		return nil
	})

	if err := fs.Parse(args); err != nil {
		return err
	}

	if *target == "" {
		fmt.Fprintf(os.Stderr, "Error: --target is required\n")
		os.Exit(1)
	}
	if *casesDir == "" {
		fmt.Fprintf(os.Stderr, "Error: --cases is required\n")
		os.Exit(1)
	}

	timeout, err := time.ParseDuration(*timeoutStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid --timeout: %v\n", err)
		os.Exit(1)
	}

	loadRes, err := testcase.LoadDir(*casesDir, *wireTmplDir, varMap)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Fatal error loading test cases: %v\n", err)
		os.Exit(1)
	}

	if len(loadRes.Errors) > 0 {
		fmt.Printf("Loaded %d test cases. (Skipped %d files due to errors)\n", len(loadRes.Cases), len(loadRes.Errors))
		for _, e := range loadRes.Errors {
			fmt.Printf("  - Error: %s: %v\n", e.File, e.Error)
		}
		fmt.Println()
	} else {
		fmt.Printf("Loaded %d test cases.\n\n", len(loadRes.Cases))
	}

	if len(loadRes.Cases) == 0 {
		fmt.Println("No test cases found.")
		return nil
	}

	fmt.Printf("Running %d test cases against %s...\n\n", len(loadRes.Cases), *target)

	mustTotal, mustPassed := 0, 0
	shouldTotal, shouldPassed := 0, 0

	for _, c := range loadRes.Cases {
		if c.Severity == testcase.SeverityMust {
			mustTotal++
		} else if c.Severity == testcase.SeverityShould {
			shouldTotal++
		}

		if c.Query.Builder == "axfr" || c.Query.Builder == "ixfr" {
			cfg := builder.Config{
				BuilderType: c.Query.Builder,
				QName:       c.Query.QName,
			}
			if c.Query.Builder == "ixfr" {
				// Parse the serial, which might be populated via template
				var serial uint32
				fmt.Sscanf(c.Query.IXFRSerial, "%d", &serial)
				cfg.IXFRSerial = serial
			}
			if c.Query.EDNS != nil {
				cfg.EDNS = c.Query.EDNS.Enabled
				cfg.UDPSize = c.Query.EDNS.UDPSize
				cfg.DNSSEC = c.Query.EDNS.DNSSEC
			}

			b := builder.NewBuilder(cfg)
			payload, _, err := b.Build()
			if err != nil {
				fmt.Printf("[ERROR] %s (%s) %s %s\n", c.ID, c.Severity, c.RFC, c.Title)
				fmt.Printf("       -> build failed: %v\n", err)
				continue
			}

			query := new(dns.Msg)
			if err := query.Unpack(payload); err != nil {
				fmt.Printf("[ERROR] %s (%s) %s %s\n", c.ID, c.Severity, c.RFC, c.Title)
				fmt.Printf("       -> unpack failed: %v\n", err)
				continue
			}

			res, err := transport.Transfer(context.Background(), *target, timeout, query)
			if err != nil {
				fmt.Printf("[ERROR] %s (%s) %s %s\n", c.ID, c.Severity, c.RFC, c.Title)
				fmt.Printf("       -> transfer failed: %v\n", err)
				continue
			}

			evalRes := assertion.EvaluateTransfer(c, res)
			if evalRes.Pass {
				fmt.Printf("[PASS] %s (%s) %s %s\n", c.ID, c.Severity, c.RFC, c.Title)
				if c.Severity == testcase.SeverityMust {
					mustPassed++
				} else if c.Severity == testcase.SeverityShould {
					shouldPassed++
				}
			} else {
				fmt.Printf("[FAIL] %s (%s) %s %s\n", c.ID, c.Severity, c.RFC, c.Title)
				for _, f := range evalRes.FailedFields {
					fmt.Printf("       -> %s\n", f)
				}
			}
			continue
		}

		var req sender.Request
		req.Target = *target
		req.Timeout = timeout
		req.Proto = "udp" // default, maybe configurable later in test case?
		
		if c.Query.Builder == "raw" {
			hStr := c.Query.Hex
			hStr = strings.ReplaceAll(hStr, " ", "")
			hStr = strings.ReplaceAll(hStr, "\n", "")
			hStr = strings.ReplaceAll(hStr, "\r", "")
			hStr = strings.ReplaceAll(hStr, "\"", "")
			hStr = strings.ReplaceAll(hStr, "'", "")
			b, err := hex.DecodeString(hStr)
			if err != nil {
				fmt.Printf("[ERROR] %s (%s) %s %s\n", c.ID, c.Severity, c.RFC, c.Title)
				fmt.Printf("       -> invalid hex string: %v\n", err)
				continue
			}
			req.RawBytes = b
		} else {
			req.QName = c.Query.QName
			
			// Handle "notify" builder
			if c.Query.Builder == "notify" {
				req.BuilderType = "notify"
			} else {
				req.BuilderType = "normal"
			}
			
			// Simple mapping for QType
			if c.Query.QType == "A" { req.QType = 1 }
			if c.Query.QType == "NS" { req.QType = 2 }
			if c.Query.QType == "CNAME" { req.QType = 5 }
			if c.Query.QType == "SOA" { req.QType = 6 }
			if c.Query.QType == "MX" { req.QType = 15 }
			if c.Query.QType == "TXT" { req.QType = 16 }
			if c.Query.QType == "AAAA" { req.QType = 28 }
			if c.Query.QType == "OPT" { req.QType = 41 }
			if req.QType == 0 { req.QType = 1 } // default to A if empty/unknown

			if c.Query.EDNS != nil {
				req.EDNS = c.Query.EDNS.Enabled
				req.UDPSize = c.Query.EDNS.UDPSize
				req.DNSSEC = c.Query.EDNS.DNSSEC
			}
		}

		resp, err := sender.Send(context.Background(), &req)
		if err != nil {
			fmt.Printf("[ERROR] %s (%s) %s %s\n", c.ID, c.Severity, c.RFC, c.Title)
			fmt.Printf("       -> send failed: %v\n", err)
			continue
		}

		res := assertion.Evaluate(c, resp)
		if res.Pass {
			fmt.Printf("[PASS] %s (%s) %s %s\n", c.ID, c.Severity, c.RFC, c.Title)
			if c.Severity == testcase.SeverityMust {
				mustPassed++
			} else if c.Severity == testcase.SeverityShould {
				shouldPassed++
			}
		} else {
			fmt.Printf("[FAIL] %s (%s) %s %s\n", c.ID, c.Severity, c.RFC, c.Title)
			for _, f := range res.FailedFields {
				fmt.Printf("       -> %s\n", f)
			}
		}
	}

	fmt.Printf("\n--- Summary ---\n")
	fmt.Printf("MUST:   %d/%d passed (%d failed)\n", mustPassed, mustTotal, mustTotal-mustPassed)
	fmt.Printf("SHOULD: %d/%d passed (%d failed)\n", shouldPassed, shouldTotal, shouldTotal-shouldPassed)
	fmt.Printf("Total:  %d/%d passed\n", mustPassed+shouldPassed, mustTotal+shouldTotal)
	
	fmt.Println()

	if mustPassed < mustTotal {
		fmt.Printf("Exit code: 1 (MUST failure exists)\n")
		os.Exit(1)
	}

	fmt.Printf("Exit code: 0\n")
	os.Exit(0)
	return nil
}
