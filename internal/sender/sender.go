package sender

import (
	"context"
	"fmt"
	"time"

	"github.com/NoelMinamino/karicomp/internal/builder/normal"
	"github.com/NoelMinamino/karicomp/internal/builder/raw"
	"github.com/NoelMinamino/karicomp/internal/transport"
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
}

type ResultStatus = transport.ResultStatus
type Response = transport.Response

const (
	StatusSuccess = transport.StatusSuccess
	StatusTimeout = transport.StatusTimeout
	StatusError   = transport.StatusError
)

type Builder interface {
	Build() ([]byte, bool, error)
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
		})
	} else {
		return nil, fmt.Errorf("either RawBytes or QName must be provided")
	}

	payload, isNormal, err := b.Build()
	if err != nil {
		return nil, err
	}

	return transport.Send(ctx, req.Target, req.Proto, req.Timeout, payload, isNormal)
}
