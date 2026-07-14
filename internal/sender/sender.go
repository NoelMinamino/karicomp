package sender

import (
	"context"
	"fmt"
	"time"

	"github.com/NoelMinamino/karicomp/internal/builder/normal"
	"github.com/NoelMinamino/karicomp/internal/builder/raw"
	"github.com/NoelMinamino/karicomp/internal/transport"
	"github.com/miekg/dns"
)

type Request struct {
	Target  string
	Proto   string
	Timeout time.Duration

	RawBytes []byte

	QName       string
	QType       uint16
	EDNS        bool
	UDPSize     uint16
	DNSSEC      bool
	BuilderType string

	TsigKeyName       string
	TsigAlgorithm     string
	TsigSecret        string
	TsigFudgeOverride *int64
}

type ResultStatus = transport.ResultStatus
type Response = transport.Response

const (
	StatusSuccess = transport.StatusSuccess
	StatusTimeout = transport.StatusTimeout
	StatusError   = transport.StatusError
)

type Builder interface {
	Build() ([]byte, bool, string, error)
}

func Send(ctx context.Context, req *Request) (*Response, error) {
	if req.Target == "" {
		return nil, fmt.Errorf("target is required")
	}

	var b Builder
	if len(req.RawBytes) > 0 {
		b = raw.NewBuilder(req.RawBytes)
	} else if req.QName != "" {
		b = normal.NewBuilder(normal.Config{
			BuilderType: req.BuilderType,
			QName:       req.QName,
			QType:       req.QType,
			EDNS:        req.EDNS,
			UDPSize:     req.UDPSize,
			DNSSEC:      req.DNSSEC,
			TsigKeyName:       req.TsigKeyName,
			TsigAlgorithm:     req.TsigAlgorithm,
			TsigSecret:        req.TsigSecret,
			TsigFudgeOverride: req.TsigFudgeOverride,
		})
	} else {
		return nil, fmt.Errorf("either RawBytes or QName must be provided")
	}

	payload, isNormal, reqMAC, err := b.Build()
	if err != nil {
		return nil, err
	}

	res, err := transport.Send(ctx, req.Target, req.Proto, req.Timeout, payload, isNormal)
	if err != nil {
		return nil, err
	}
	res.ReqRawBytes = payload

	if reqMAC != "" && req.TsigSecret != "" && res.RawBytes != nil {
		verifyBytes := res.RawBytes
		if req.Proto == "tcp" && isNormal && len(verifyBytes) >= 2 {
			verifyBytes = verifyBytes[2:]
		}
		err = dns.TsigVerify(verifyBytes, req.TsigSecret, reqMAC, false)
		if err == nil {
			res.TsigStatus = "OK"
		} else {
			if err == dns.ErrSig {
				res.TsigStatus = "BADSIG"
			} else if err == dns.ErrKey {
				res.TsigStatus = "BADKEY"
			} else if err == dns.ErrTime {
				res.TsigStatus = "BADTIME"
			} else {
				// Other verification error
				res.TsigStatus = fmt.Sprintf("ERROR: %v", err)
			}
		}
	} else {
		res.TsigStatus = "NO_TSIG"
	}

	return res, nil
}
