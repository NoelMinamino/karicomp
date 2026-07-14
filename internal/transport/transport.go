package transport

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"time"

	"github.com/miekg/dns"
)

type ResultStatus int

const (
	StatusSuccess ResultStatus = iota
	StatusTimeout
	StatusError
)

type Response struct {
	Status      ResultStatus
	Error       error
	RawBytes    []byte
	ReqRawBytes []byte
	Msg         *dns.Msg
	DecodeError error
	RTT         time.Duration
	TsigStatus  string
}

// Send sends the payload to the target via the specified protocol.
// If isNormal is true and proto is "tcp", a 2-byte length prefix is automatically added.
func Send(ctx context.Context, target, proto string, timeout time.Duration, payload []byte, isNormal bool) (*Response, error) {
	if proto == "" {
		proto = "udp"
	}
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	var txBytes []byte
	if proto == "tcp" && isNormal {
		l := make([]byte, 2)
		binary.BigEndian.PutUint16(l, uint16(len(payload)))
		txBytes = append(l, payload...)
	} else {
		txBytes = payload
	}

	start := time.Now()

	var d net.Dialer
	d.Timeout = timeout
	conn, err := d.DialContext(ctx, proto, target)
	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return &Response{Status: StatusTimeout, RTT: time.Since(start)}, nil
		}
		return &Response{Status: StatusError, Error: err, RTT: time.Since(start)}, nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	_, err = conn.Write(txBytes)
	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return &Response{Status: StatusTimeout, RTT: time.Since(start)}, nil
		}
		return &Response{Status: StatusError, Error: err, RTT: time.Since(start)}, nil
	}

	var rxBytes []byte

	if proto == "udp" {
		buf := make([]byte, 65535)
		n, err := conn.Read(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return &Response{Status: StatusTimeout, RTT: time.Since(start)}, nil
			}
			return &Response{Status: StatusError, Error: err, RTT: time.Since(start)}, nil
		}
		rxBytes = buf[:n]
	} else {
		// tcp
		if isNormal {
			lengthBytes := make([]byte, 2)
			_, err := io.ReadFull(conn, lengthBytes)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					return &Response{Status: StatusTimeout, RTT: time.Since(start)}, nil
				}
				return &Response{Status: StatusError, Error: err, RTT: time.Since(start)}, nil
			}
			length := binary.BigEndian.Uint16(lengthBytes)
			payloadBytes := make([]byte, length)
			_, err = io.ReadFull(conn, payloadBytes)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					return &Response{Status: StatusTimeout, RTT: time.Since(start)}, nil
				}
				return &Response{Status: StatusError, Error: err, RTT: time.Since(start)}, nil
			}
			rxBytes = append(lengthBytes, payloadBytes...)
		} else {
			buf := make([]byte, 65535)
			n, err := conn.Read(buf)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					if n == 0 {
						return &Response{Status: StatusTimeout, RTT: time.Since(start)}, nil
					}
				} else if err != io.EOF {
					return &Response{Status: StatusError, Error: err, RTT: time.Since(start)}, nil
				}
			}
			rxBytes = buf[:n]
		}
	}

	rtt := time.Since(start)

	decodeBytes := rxBytes
	if proto == "tcp" && isNormal && len(rxBytes) >= 2 {
		decodeBytes = rxBytes[2:]
	}

	msg := new(dns.Msg)
	err = msg.Unpack(decodeBytes)

	if err != nil && proto == "tcp" && !isNormal && len(decodeBytes) > 2 {
		msg2 := new(dns.Msg)
		if err2 := msg2.Unpack(decodeBytes[2:]); err2 == nil {
			msg = msg2
			err = nil
		}
	}

	var finalMsg *dns.Msg
	if err == nil {
		finalMsg = msg
	}

	return &Response{
		Status:      StatusSuccess,
		RawBytes:    rxBytes,
		Msg:         finalMsg,
		DecodeError: err,
		RTT:         rtt,
	}, nil
}
