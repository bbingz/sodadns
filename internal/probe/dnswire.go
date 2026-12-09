package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

type QType uint16

const (
	TypeA     QType = 1
	TypeNS    QType = 2
	TypeCNAME QType = 5
	TypeSOA   QType = 6
	TypePTR   QType = 12
	TypeTXT   QType = 16
	TypeAAAA  QType = 28
	TypeHTTPS QType = 65
)

func (t QType) String() string {
	switch t {
	case TypeA:
		return "A"
	case TypeNS:
		return "NS"
	case TypeCNAME:
		return "CNAME"
	case TypeSOA:
		return "SOA"
	case TypePTR:
		return "PTR"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	case TypeHTTPS:
		return "HTTPS"
	default:
		return fmt.Sprintf("TYPE%d", uint16(t))
	}
}

type Rcode uint16

const (
	RcodeNoError  Rcode = 0
	RcodeFormErr  Rcode = 1
	RcodeServFail Rcode = 2
	RcodeNXDomain Rcode = 3
	RcodeRefused  Rcode = 5
)

func (r Rcode) String() string {
	switch r {
	case RcodeNoError:
		return "NOERROR"
	case RcodeFormErr:
		return "FORMERR"
	case RcodeServFail:
		return "SERVFAIL"
	case RcodeNXDomain:
		return "NXDOMAIN"
	case RcodeRefused:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", uint16(r))
	}
}

const (
	dnsHeaderSize       = 12
	classIN             = uint16(1)
	typeOPT             = QType(41)
	ednsUDPPayloadSize  = uint16(1232)
	maxDNSNameWireLen   = 255
	maxDNSLabelLen      = 63
	maxCompressionJumps = 128
	udpReadBufSize      = 4096
)

var (
	ErrShortPacket     = errors.New("dns packet too short")
	ErrIDMismatch      = errors.New("dns transaction id mismatch")
	ErrNotResponse     = errors.New("dns packet is not a response")
	ErrCompressionLoop = errors.New("dns compression pointer loop")
	ErrInvalidPacket   = errors.New("dns packet malformed")
	ErrInvalidQName    = errors.New("dns qname invalid")
)

type QueryResult struct {
	Rcode          Rcode
	AnswerCount    int
	AuthorityCount int
	SOAMName       string
	IPs            []netip.Addr
	MinTTL         uint32
	Truncated      bool
	Latency        time.Duration
	RawLen         int
}

var queryIDSeq atomic.Uint32

func init() {
	var seed [4]byte
	if _, err := rand.Read(seed[:]); err == nil {
		queryIDSeq.Store(binary.BigEndian.Uint32(seed[:]))
	} else {
		queryIDSeq.Store(uint32(time.Now().UnixNano()))
	}
}

func nextQueryID() uint16 {
	return uint16(queryIDSeq.Add(1))
}

func EncodeQuery(id uint16, qname string, qtype QType) ([]byte, error) {
	wireName, err := encodeQName(qname)
	if err != nil {
		return nil, err
	}

	const optRecordLen = 11
	buf := make([]byte, 0, dnsHeaderSize+len(wireName)+4+optRecordLen)

	var header [dnsHeaderSize]byte
	binary.BigEndian.PutUint16(header[0:2], id)
	binary.BigEndian.PutUint16(header[2:4], 0x0100)
	binary.BigEndian.PutUint16(header[4:6], 1)
	binary.BigEndian.PutUint16(header[10:12], 1)
	buf = append(buf, header[:]...)

	buf = append(buf, wireName...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(qtype))
	buf = binary.BigEndian.AppendUint16(buf, classIN)

	buf = append(buf, 0x00)
	buf = binary.BigEndian.AppendUint16(buf, uint16(typeOPT))
	buf = binary.BigEndian.AppendUint16(buf, ednsUDPPayloadSize)
	buf = binary.BigEndian.AppendUint32(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, 0)

	return buf, nil
}

func encodeQName(qname string) ([]byte, error) {
	if qname == "" {
		return nil, fmt.Errorf("%w: empty name", ErrInvalidQName)
	}
	if qname == "." {
		return []byte{0x00}, nil
	}

	trimmed := strings.TrimSuffix(qname, ".")
	if trimmed == "" {
		return nil, fmt.Errorf("%w: %q", ErrInvalidQName, qname)
	}

	labels := strings.Split(trimmed, ".")
	wireLen := 1
	for _, label := range labels {
		if len(label) == 0 || len(label) > maxDNSLabelLen {
			return nil, fmt.Errorf("%w: invalid label length in %q", ErrInvalidQName, qname)
		}
		wireLen += 1 + len(label)
	}
	if wireLen > maxDNSNameWireLen {
		return nil, fmt.Errorf("%w: wire length %d exceeds %d", ErrInvalidQName, wireLen, maxDNSNameWireLen)
	}

	out := make([]byte, 0, wireLen)
	for _, label := range labels {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0x00)
	return out, nil
}

func DecodeResponse(packet []byte, expectedID uint16) (QueryResult, error) {
	return decodeResponse(packet, expectedID, true)
}

func decodeResponseForQuestion(packet []byte, expectedID uint16, expectedQName string, expectedQType QType, extractIPs bool) (QueryResult, error) {
	res, err := decodeResponse(packet, expectedID, extractIPs)
	if err != nil {
		return QueryResult{}, err
	}
	qdCount := int(binary.BigEndian.Uint16(packet[4:6]))
	if qdCount == 0 {
		if res.Rcode == RcodeNoError || res.Rcode == RcodeNXDomain {
			return QueryResult{}, fmt.Errorf("%w: response missing question section", ErrInvalidPacket)
		}
		return res, nil
	}
	gotName, nextOff, err := decodeName(packet, dnsHeaderSize)
	if err != nil {
		return QueryResult{}, fmt.Errorf("question 0: %w", err)
	}
	if nextOff+4 > len(packet) {
		return QueryResult{}, fmt.Errorf("question 0: %w", ErrInvalidPacket)
	}
	gotType := QType(binary.BigEndian.Uint16(packet[nextOff : nextOff+2]))
	gotClass := binary.BigEndian.Uint16(packet[nextOff+2 : nextOff+4])
	wantName := strings.TrimSuffix(asciiLower(strings.TrimSpace(expectedQName)), ".")
	if gotName != wantName || gotType != expectedQType || gotClass != classIN {
		return QueryResult{}, fmt.Errorf("%w: question mismatch (got %s/%s/%d, want %s/%s/%d)", ErrInvalidPacket, gotName, gotType, gotClass, wantName, expectedQType, classIN)
	}
	return res, nil
}

func asciiLower(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if b.Len() == 0 {
				b.Grow(len(s))
				b.WriteString(s[:i])
			}
			b.WriteByte(c + ('a' - 'A'))
		} else if b.Len() > 0 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return s
	}
	return b.String()
}

func decodeName(packet []byte, offset int) (string, int, error) {
	var labels []string
	pos := offset
	nextOffset := 0
	jumped := false
	jumps := 0
	wireLen := 0

	for {
		if pos >= len(packet) {
			return "", 0, ErrInvalidPacket
		}
		length := packet[pos]
		switch {
		case length == 0:
			wireLen++
			if wireLen > maxDNSNameWireLen {
				return "", 0, ErrInvalidPacket
			}
			if !jumped {
				nextOffset = pos + 1
			}
			return strings.Join(labels, "."), nextOffset, nil
		case length&0xc0 == 0:
			labelEnd := pos + 1 + int(length)
			if labelEnd > len(packet) {
				return "", 0, ErrInvalidPacket
			}
			wireLen += 1 + int(length)
			if wireLen >= maxDNSNameWireLen {
				return "", 0, ErrInvalidPacket
			}
			labels = append(labels, asciiLower(string(packet[pos+1:labelEnd])))
			pos = labelEnd
		case length&0xc0 == 0xc0:
			if pos+1 >= len(packet) {
				return "", 0, ErrInvalidPacket
			}
			ptr := int(binary.BigEndian.Uint16(packet[pos:pos+2]) & 0x3fff)
			if ptr < dnsHeaderSize || ptr >= len(packet) || ptr == pos {
				return "", 0, ErrInvalidPacket
			}
			if !jumped {
				nextOffset = pos + 2
				jumped = true
			}
			jumps++
			if jumps > maxCompressionJumps {
				return "", 0, ErrCompressionLoop
			}
			pos = ptr
		default:
			return "", 0, fmt.Errorf("%w: invalid label prefix 0x%02x", ErrInvalidPacket, length)
		}
	}
}

func decodeResponse(packet []byte, expectedID uint16, extractIPs bool) (QueryResult, error) {
	if len(packet) < dnsHeaderSize {
		return QueryResult{}, fmt.Errorf("%w: len=%d", ErrShortPacket, len(packet))
	}

	id := binary.BigEndian.Uint16(packet[0:2])
	if id != expectedID {
		return QueryResult{}, fmt.Errorf("%w: got 0x%04x, want 0x%04x", ErrIDMismatch, id, expectedID)
	}

	flags := binary.BigEndian.Uint16(packet[2:4])
	if flags&0x8000 == 0 {
		return QueryResult{}, ErrNotResponse
	}

	truncated := flags&0x0200 != 0
	rcode := Rcode(flags & 0x000f)

	qdCount := int(binary.BigEndian.Uint16(packet[4:6]))
	anCount := int(binary.BigEndian.Uint16(packet[6:8]))
	nsCount := int(binary.BigEndian.Uint16(packet[8:10]))
	arCount := int(binary.BigEndian.Uint16(packet[10:12]))

	offset := dnsHeaderSize
	for i := 0; i < qdCount; i++ {
		var err error
		offset, err = skipName(packet, offset)
		if err != nil {
			return QueryResult{}, fmt.Errorf("question %d: %w", i, err)
		}
		if offset+4 > len(packet) {
			return QueryResult{}, fmt.Errorf("question %d: %w", i, ErrInvalidPacket)
		}
		offset += 4
	}

	var ips []netip.Addr
	var minTTL uint32
	hasTTL := false

	for i := 0; i < anCount; i++ {
		var err error
		offset, err = skipName(packet, offset)
		if err != nil {
			return QueryResult{}, fmt.Errorf("answer %d: %w", i, err)
		}
		if offset+10 > len(packet) {
			return QueryResult{}, fmt.Errorf("answer %d: %w", i, ErrInvalidPacket)
		}
		rrType := QType(binary.BigEndian.Uint16(packet[offset : offset+2]))
		rrClass := binary.BigEndian.Uint16(packet[offset+2 : offset+4])
		ttl := binary.BigEndian.Uint32(packet[offset+4 : offset+8])
		rdLen := int(binary.BigEndian.Uint16(packet[offset+8 : offset+10]))
		offset += 10
		if offset+rdLen > len(packet) {
			return QueryResult{}, fmt.Errorf("answer %d rdata: %w", i, ErrInvalidPacket)
		}
		rdata := packet[offset : offset+rdLen]
		offset += rdLen

		if !hasTTL || ttl < minTTL {
			minTTL = ttl
			hasTTL = true
		}

		if rrClass == classIN {
			switch rrType {
			case TypeA:
				if rdLen != 4 {
					return QueryResult{}, fmt.Errorf("answer %d A rdata len %d: %w", i, rdLen, ErrInvalidPacket)
				}
				if extractIPs {
					ips = append(ips, netip.AddrFrom4([4]byte(rdata)))
				}
			case TypeAAAA:
				if rdLen != 16 {
					return QueryResult{}, fmt.Errorf("answer %d AAAA rdata len %d: %w", i, rdLen, ErrInvalidPacket)
				}
				if extractIPs {
					ips = append(ips, netip.AddrFrom16([16]byte(rdata)))
				}
			}
		}
	}

	var soaMName string
	if !truncated && (nsCount > 0 || arCount > 0) {
		var err error
		for i := 0; i < nsCount; i++ {
			offset, err = skipName(packet, offset)
			if err != nil {
				return QueryResult{}, fmt.Errorf("authority %d: %w", i, err)
			}
			if offset+10 > len(packet) {
				return QueryResult{}, fmt.Errorf("authority %d: %w", i, ErrInvalidPacket)
			}
			rrType := QType(binary.BigEndian.Uint16(packet[offset : offset+2]))
			rrClass := binary.BigEndian.Uint16(packet[offset+2 : offset+4])
			rdLen := int(binary.BigEndian.Uint16(packet[offset+8 : offset+10]))
			offset += 10
			if offset+rdLen > len(packet) {
				return QueryResult{}, fmt.Errorf("authority %d rdata: %w", i, ErrInvalidPacket)
			}
			rdataEnd := offset + rdLen
			if rrClass == classIN && rrType == TypeSOA && soaMName == "" {
				mname, nextOff, decErr := decodeName(packet, offset)
				if decErr != nil || nextOff > rdataEnd {
					return QueryResult{}, fmt.Errorf("authority %d SOA rdata: %w", i, ErrInvalidPacket)
				}
				soaMName = mname
			}
			offset = rdataEnd
		}
		for i := 0; i < arCount; i++ {
			offset, err = skipName(packet, offset)
			if err != nil {
				return QueryResult{}, fmt.Errorf("additional %d: %w", i, err)
			}
			if offset+10 > len(packet) {
				return QueryResult{}, fmt.Errorf("additional %d: %w", i, ErrInvalidPacket)
			}
			rrType := QType(binary.BigEndian.Uint16(packet[offset : offset+2]))
			ttl := binary.BigEndian.Uint32(packet[offset+4 : offset+8])
			rdLen := int(binary.BigEndian.Uint16(packet[offset+8 : offset+10]))
			offset += 10
			if offset+rdLen > len(packet) {
				return QueryResult{}, fmt.Errorf("additional %d rdata: %w", i, ErrInvalidPacket)
			}
			if rrType == typeOPT {
				extRcode := uint16(ttl>>24) << 4
				rcode = Rcode(extRcode | uint16(rcode))
			}
			offset += rdLen
		}
	}

	return QueryResult{
		Rcode:          rcode,
		AnswerCount:    anCount,
		AuthorityCount: nsCount,
		SOAMName:       soaMName,
		IPs:            ips,
		MinTTL:         minTTL,
		Truncated:      truncated,
		RawLen:         len(packet),
	}, nil
}

func skipName(packet []byte, offset int) (int, error) {
	if offset < 0 || offset >= len(packet) {
		return 0, fmt.Errorf("%w: name offset %d out of bounds", ErrInvalidPacket, offset)
	}

	pos := offset
	nextOffset := -1
	jumps := 0
	nameLen := 0

	for {
		if pos >= len(packet) {
			return 0, fmt.Errorf("%w: truncated name", ErrInvalidPacket)
		}
		length := int(packet[pos])
		if length == 0 {
			nameLen++
			if nameLen > maxDNSNameWireLen {
				if jumps > 0 {
					return 0, fmt.Errorf("%w: expanded name exceeds %d bytes", ErrCompressionLoop, maxDNSNameWireLen)
				}
				return 0, fmt.Errorf("%w: name exceeds %d bytes", ErrInvalidPacket, maxDNSNameWireLen)
			}
			if nextOffset < 0 {
				nextOffset = pos + 1
			}
			return nextOffset, nil
		}

		switch length & 0xc0 {
		case 0x00:
			if pos+1+length >= len(packet) {
				return 0, fmt.Errorf("%w: truncated label", ErrInvalidPacket)
			}
			nameLen += 1 + length
			if nameLen > maxDNSNameWireLen {
				if jumps > 0 {
					return 0, fmt.Errorf("%w: expanded name exceeds %d bytes", ErrCompressionLoop, maxDNSNameWireLen)
				}
				return 0, fmt.Errorf("%w: name exceeds %d bytes", ErrInvalidPacket, maxDNSNameWireLen)
			}
			pos += 1 + length
		case 0xc0:
			if pos+1 >= len(packet) {
				return 0, fmt.Errorf("%w: truncated compression pointer", ErrInvalidPacket)
			}
			ptr := (length&0x3f)<<8 | int(packet[pos+1])
			if ptr < dnsHeaderSize || ptr >= len(packet) {
				return 0, fmt.Errorf("%w: compression pointer %d out of bounds", ErrInvalidPacket, ptr)
			}
			if ptr == pos {
				return 0, ErrCompressionLoop
			}
			if nextOffset < 0 {
				nextOffset = pos + 2
			}
			jumps++
			if jumps > maxCompressionJumps {
				return 0, ErrCompressionLoop
			}
			pos = ptr
		default:
			return 0, fmt.Errorf("%w: invalid label prefix 0x%02x", ErrInvalidPacket, length)
		}
	}
}

func ExchangeUDP(ctx context.Context, addr, qname string, qtype QType) (QueryResult, error) {
	id := nextQueryID()
	query, err := EncodeQuery(id, qname, qtype)
	if err != nil {
		return QueryResult{}, err
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return QueryResult{}, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return QueryResult{}, err
		}
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stop()

	var respBuf [udpReadBufSize]byte
	start := time.Now()
	if _, err := conn.Write(query); err != nil {
		return QueryResult{}, err
	}
	n, err := conn.Read(respBuf[:])
	latency := time.Since(start)
	if err != nil {
		return QueryResult{}, err
	}

	res, err := decodeResponseForQuestion(respBuf[:n], id, qname, qtype, true)
	if err != nil {
		return QueryResult{}, err
	}
	res.Latency = latency
	return res, nil
}

func ExchangeTCP(ctx context.Context, addr, qname string, qtype QType) (QueryResult, error) {
	id := nextQueryID()
	query, err := EncodeQuery(id, qname, qtype)
	if err != nil {
		return QueryResult{}, err
	}
	if len(query) > 0xffff {
		return QueryResult{}, fmt.Errorf("%w: query too large for tcp framing", ErrInvalidPacket)
	}

	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(query)))
	copy(frame[2:], query)

	var dialer net.Dialer
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return QueryResult{}, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return QueryResult{}, err
		}
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stop()

	if _, err := conn.Write(frame); err != nil {
		return QueryResult{}, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return QueryResult{}, err
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen == 0 {
		return QueryResult{}, fmt.Errorf("%w: tcp length=0", ErrShortPacket)
	}

	resp := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return QueryResult{}, err
	}
	latency := time.Since(start)

	res, err := decodeResponseForQuestion(resp, id, qname, qtype, true)
	if err != nil {
		return QueryResult{}, err
	}
	res.Latency = latency
	return res, nil
}
