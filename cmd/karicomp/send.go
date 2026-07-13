package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
	builder "github.com/NoelMinamino/karicomp/internal/builder/normal"
	"github.com/NoelMinamino/karicomp/internal/sender"
	"github.com/NoelMinamino/karicomp/internal/transport"
)

func runSendCmd(args []string) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	target := fs.String("target", "", "Target host:port (required)")
	proto := fs.String("proto", "udp", "Protocol (udp or tcp)")
	hexStr := fs.String("hex", "", "Hex string to send (or '-' for stdin)")
	fileStr := fs.String("file", "", "File to send as raw bytes (or '-' for stdin)")
	qname := fs.String("qname", "", "Query name")
	qtype := fs.String("qtype", "A", "Query type (default: A)")
	edns := fs.Bool("edns", false, "Enable EDNS0")
	udpSize := fs.Int("udp-size", 4096, "EDNS0 UDP payload size")
	dnssec := fs.Bool("dnssec", false, "Set DO bit in EDNS0")
	ixfrSerial := fs.Uint("ixfr-serial", 0, "Serial number for IXFR query")
	timeoutStr := fs.String("timeout", "2s", "Timeout duration")
	
	tsigKey := fs.String("tsig-key", "", "TSIG Key Name")
	tsigSecret := fs.String("tsig-secret", "", "TSIG Secret (Base64)")
	tsigAlg := fs.String("tsig-alg", "hmac-sha256", "TSIG Algorithm (default: hmac-sha256)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if *target == "" {
		fmt.Fprintf(os.Stderr, "エラー: --target は必須です\n")
		os.Exit(1)
	}

	// Validate exclusiveness
	inputs := 0
	if *hexStr != "" {
		inputs++
	}
	if *fileStr != "" {
		inputs++
	}
	if *qname != "" {
		inputs++
	}

	if inputs == 0 {
		fmt.Fprintf(os.Stderr, "エラー: 入力データソース (--hex, --file, --qname のいずれか) が指定されていません\n")
		os.Exit(1)
	}
	if inputs > 1 {
		fmt.Fprintf(os.Stderr, "エラー: --hex, --file, --qname は排他指定です\n")
		os.Exit(1)
	}

	if *dnssec && !*edns {
		fmt.Fprintf(os.Stderr, "エラー: --dnssec を指定する場合は --edns も指定してください\n")
		os.Exit(1)
	}

	timeout, err := time.ParseDuration(*timeoutStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "エラー: 無効な --timeout: %v\n", err)
		os.Exit(1)
	}

	var rawBytes []byte
	if *hexStr != "" {
		var hStr string
		if *hexStr == "-" {
			b, err := io.ReadAll(os.Stdin)
			if err != nil {
				fmt.Fprintf(os.Stderr, "エラー: 標準入力の読み込みに失敗: %v\n", err)
				os.Exit(1)
			}
			hStr = strings.TrimSpace(string(b))
		} else {
			hStr = *hexStr
		}
		
		// Remove spaces, newlines, and quotes from hex string if any
		hStr = strings.ReplaceAll(hStr, " ", "")
		hStr = strings.ReplaceAll(hStr, "\n", "")
		hStr = strings.ReplaceAll(hStr, "\r", "")
		hStr = strings.ReplaceAll(hStr, "\"", "")
		hStr = strings.ReplaceAll(hStr, "'", "")

		rb, err := hex.DecodeString(hStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "エラー: 16進文字列のデコードに失敗: %v\n", err)
			os.Exit(1)
		}
		rawBytes = rb
	} else if *fileStr != "" {
		var b []byte
		var err error
		if *fileStr == "-" {
			b, err = io.ReadAll(os.Stdin)
		} else {
			b, err = os.ReadFile(*fileStr)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "エラー: ファイル読み込みに失敗: %v\n", err)
			os.Exit(1)
		}
		rawBytes = b
	}

	var qt uint16
	isTransfer := false
	if *qname != "" {
		upperQT := strings.ToUpper(*qtype)
		t, ok := dns.StringToType[upperQT]
		if !ok {
			fmt.Fprintf(os.Stderr, "エラー: 不正なQTYPEです: %s\n", *qtype)
			os.Exit(1)
		}
		qt = t
		if upperQT == "AXFR" || upperQT == "IXFR" {
			isTransfer = true
		}
	}

	if isTransfer {
		bType := strings.ToLower(*qtype)
		cfg := builder.Config{
			BuilderType: bType,
			QName:       *qname,
			EDNS:        *edns,
			UDPSize:     uint16(*udpSize),
			DNSSEC:      *dnssec,
		}
		if bType == "ixfr" {
			cfg.IXFRSerial = uint32(*ixfrSerial)
		}

		b := builder.NewBuilder(cfg)
		payload, _, _, err := b.Build()
		if err != nil {
			fmt.Fprintf(os.Stderr, "エラー: クエリ構築に失敗: %v\n", err)
			os.Exit(1)
		}

		query := new(dns.Msg)
		if err := query.Unpack(payload); err != nil {
			fmt.Fprintf(os.Stderr, "エラー: クエリデコードに失敗: %v\n", err)
			os.Exit(1)
		}

		res, err := transport.Transfer(context.Background(), *target, timeout, query)
		if err != nil {
			fmt.Fprintf(os.Stderr, "エラー: %v\n", err)
			os.Exit(1)
		}

		if res.Status == transport.StatusError {
			fmt.Fprintf(os.Stderr, "通信エラー: %v\n", res.Error)
			os.Exit(1)
		}
		if res.Status == transport.StatusTimeout {
			fmt.Printf("Status: No Response (timeout=%v)\n", timeout)
			os.Exit(2)
		}

		for i, raw := range res.RawMessages {
			fmt.Printf("\n--- Message %d: Raw Hex Dump ---\n", i+1)
			fmt.Print(hex.Dump(raw))
			fmt.Printf("\n--- Message %d: Decode Result ---\n", i+1)
			if msg := res.Messages[i]; msg != nil {
				fmt.Print(msg.String())
			} else {
				fmt.Println("デコード不能")
			}
		}

		fmt.Printf("\n--- Transfer Summary ---\n")
		fmt.Printf("Message Count: %d\n", res.MessageCount)
		fmt.Printf("Total RTT: %v\n", res.TotalRTT)
		return nil
	}

	req := &sender.Request{
		Target:   *target,
		Proto:    *proto,
		Timeout:  timeout,
		RawBytes: rawBytes,
		QName:    *qname,
		QType:    qt,
		EDNS:     *edns,
		UDPSize:  uint16(*udpSize),
		DNSSEC:   *dnssec,
		TsigKeyName:   *tsigKey,
		TsigSecret:    *tsigSecret,
		TsigAlgorithm: *tsigAlg,
	}

	res, err := sender.Send(context.Background(), req)
	if err != nil {
		// This should only happen for fatal validation errors from Send
		fmt.Fprintf(os.Stderr, "エラー: %v\n", err)
		os.Exit(1)
	}

	if res.Status == sender.StatusError {
		fmt.Fprintf(os.Stderr, "通信エラー: %v\n", res.Error)
		os.Exit(1)
	}

	if res.Status == sender.StatusTimeout {
		fmt.Printf("Status: No Response (timeout=%v)\n", req.Timeout)
		os.Exit(2)
	}

	// Success
	fmt.Printf("--- Raw Hex Dump ---\n")
	fmt.Print(hex.Dump(res.RawBytes))
	fmt.Printf("\n--- Decode Result ---\n")
	if res.Msg != nil {
		fmt.Print(res.Msg.String())
		fmt.Printf("\n--- Summary ---\n")
		fmt.Printf("RCODE: %s, RTT: %v, Size: %d bytes\n", dns.RcodeToString[res.Msg.Rcode], res.RTT, len(res.RawBytes))
		if res.TsigStatus != "" && res.TsigStatus != "NO_TSIG" {
			fmt.Printf("TSIG: %s\n", res.TsigStatus)
		}
		
		var flags []string
		if res.Msg.MsgHdr.Authoritative {
			flags = append(flags, "AA")
		}
		if res.Msg.MsgHdr.Truncated {
			flags = append(flags, "TC")
		}
		if res.Msg.MsgHdr.RecursionDesired {
			flags = append(flags, "RD")
		}
		if res.Msg.MsgHdr.RecursionAvailable {
			flags = append(flags, "RA")
		}
		if res.Msg.MsgHdr.AuthenticatedData {
			flags = append(flags, "AD")
		}
		if res.Msg.MsgHdr.CheckingDisabled {
			flags = append(flags, "CD")
		}
		fmt.Printf("Flags: %s\n", strings.Join(flags, " "))
	} else {
		fmt.Printf("デコード不能: %v\n", res.DecodeError)
		fmt.Printf("\n--- Summary ---\n")
		fmt.Printf("RTT: %v, Size: %d bytes\n", res.RTT, len(res.RawBytes))
	}

	return nil
}
