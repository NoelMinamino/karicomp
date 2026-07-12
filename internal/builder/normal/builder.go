package normal

import (
	"fmt"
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
}

type Builder struct {
	cfg Config
}

func NewBuilder(cfg Config) *Builder {
	return &Builder{cfg: cfg}
}

func (b *Builder) Build() ([]byte, bool, error) {
	msg := new(dns.Msg)
	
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

	payload, err := msg.Pack()
	if err != nil {
		return nil, false, fmt.Errorf("failed to pack query: %w", err)
	}
	return payload, true, nil
}
