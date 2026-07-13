package normal

import (
	"fmt"
	"time"

	"github.com/miekg/dns"
)

type Config struct {
	BuilderType string // "normal", "axfr", "ixfr", "notify"
	QName       string
	QType       uint16
	EDNS        bool
	UDPSize     uint16
	DNSSEC      bool
	IXFRSerial  uint32 // used for IXFR

	TsigKeyName       string
	TsigAlgorithm     string
	TsigSecret        string
	TsigFudgeOverride *int64
}

type Builder struct {
	cfg Config
}

func NewBuilder(cfg Config) *Builder {
	return &Builder{cfg: cfg}
}

func (b *Builder) Build() ([]byte, bool, string, error) {
	// User Requirement 1: State Pollution Prevention
	// Generate a completely clean dns.Msg instance for EVERY query to prevent state pollution.
	msg := new(dns.Msg)
	msg.Extra = make([]dns.RR, 0)
	
	switch b.cfg.BuilderType {
	case "axfr":
		msg.SetQuestion(dns.Fqdn(b.cfg.QName), dns.TypeAXFR)
	case "ixfr":
		msg.SetQuestion(dns.Fqdn(b.cfg.QName), dns.TypeIXFR)
		// RFC 1995 §3: Authority section must contain SOA with requested serial
		soa := new(dns.SOA)
		soa.Hdr = dns.RR_Header{
			Name:   dns.Fqdn(b.cfg.QName),
			Rrtype: dns.TypeSOA,
			Class:  dns.ClassINET,
			Ttl:    0,
		}
		// Dummy values for everything except Serial
		soa.Ns = "."
		soa.Mbox = "."
		soa.Serial = b.cfg.IXFRSerial
		soa.Refresh = 0
		soa.Retry = 0
		soa.Expire = 0
		soa.Minttl = 0
		msg.Ns = append(msg.Ns, soa)
	case "notify":
		msg.SetQuestion(dns.Fqdn(b.cfg.QName), dns.TypeSOA)
		msg.Opcode = dns.OpcodeNotify
		msg.Authoritative = true // RFC 1996 §3.7: AA bit should be 1
	default:
		// normal
		msg.SetQuestion(dns.Fqdn(b.cfg.QName), b.cfg.QType)
	}

	if b.cfg.EDNS {
		opt := new(dns.OPT)
		opt.Hdr.Name = "."
		opt.Hdr.Rrtype = dns.TypeOPT
		if b.cfg.UDPSize > 0 {
			opt.SetUDPSize(b.cfg.UDPSize)
		} else {
			opt.SetUDPSize(4096)
		}
		opt.SetDo(b.cfg.DNSSEC)
		msg.Extra = append(msg.Extra, opt)
	}

	var payload []byte
	var err error
	reqMAC := ""

	if b.cfg.TsigKeyName != "" && b.cfg.TsigSecret != "" {
		alg := b.cfg.TsigAlgorithm
		if alg == "" {
			alg = dns.HmacSHA256
		} else {
			alg = dns.Fqdn(alg)
		}
		
		// Create the TSIG record in msg.Extra
		msg.SetTsig(dns.Fqdn(b.cfg.TsigKeyName), alg, 300, time.Now().Unix())

		// If BADTIME testing is requested via FudgeOverride, overwrite TimeSigned before packing
		if b.cfg.TsigFudgeOverride != nil {
			for _, extra := range msg.Extra {
				if t, ok := extra.(*dns.TSIG); ok {
					t.TimeSigned = uint64(time.Now().Unix() + *b.cfg.TsigFudgeOverride)
					break
				}
			}
		}

		payload, reqMAC, err = dns.TsigGenerate(msg, b.cfg.TsigSecret, "", false)
		if err != nil {
			return nil, false, "", fmt.Errorf("failed to generate tsig: %w", err)
		}
	} else {
		payload, err = msg.Pack()
		if err != nil {
			return nil, false, "", fmt.Errorf("failed to pack query: %w", err)
		}
	}

	return payload, true, reqMAC, nil
}
