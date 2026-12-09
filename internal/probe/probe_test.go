package probe

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type mockRR struct {
	nameCompressed bool
	rawName        []byte
	qtype          QType
	ttl            uint32
	rdata          []byte
}

func buildMockResponse(req []byte, rcode Rcode, answers []mockRR, opts ...func([]byte) []byte) []byte {
	id := binary.BigEndian.Uint16(req[0:2])
	qEnd, err := skipName(req, dnsHeaderSize)
	if err != nil || qEnd+4 > len(req) {
		return nil
	}
	question := req[dnsHeaderSize : qEnd+4]

	resp := make([]byte, dnsHeaderSize, dnsHeaderSize+len(question)+64)
	binary.BigEndian.PutUint16(resp[0:2], id)
	flags := uint16(0x8180) | (uint16(rcode) & 0x000f)
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(answers)))
	resp = append(resp, question...)

	for _, rr := range answers {
		if rr.nameCompressed || len(rr.rawName) == 0 {
			resp = append(resp, 0xc0, 0x0c)
		} else {
			resp = append(resp, rr.rawName...)
		}
		resp = binary.BigEndian.AppendUint16(resp, uint16(rr.qtype))
		resp = binary.BigEndian.AppendUint16(resp, classIN)
		resp = binary.BigEndian.AppendUint32(resp, rr.ttl)
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(rr.rdata)))
		resp = append(resp, rr.rdata...)
	}

	for _, fn := range opts {
		resp = fn(resp)
	}
	return resp
}

func parseMockQuestion(req []byte) (string, QType, bool) {
	if len(req) < dnsHeaderSize+5 {
		return "", 0, false
	}
	pos := dnsHeaderSize
	var labels []string
	for pos < len(req) {
		l := int(req[pos])
		if l == 0 {
			pos++
			break
		}
		if pos+1+l > len(req) {
			return "", 0, false
		}
		labels = append(labels, string(req[pos+1:pos+1+l]))
		pos += 1 + l
	}
	if pos+4 > len(req) {
		return "", 0, false
	}
	qtype := QType(binary.BigEndian.Uint16(req[pos : pos+2]))
	if len(labels) == 0 {
		return ".", qtype, true
	}
	return strings.ToLower(strings.Join(labels, ".")), qtype, true
}

type mockDNSServer struct {
	addr    string
	udpConn net.PacketConn
	tcpLn   net.Listener
	count   atomic.Int64
	wg      sync.WaitGroup
}

func startMockDNSServer(t *testing.T, withTCP bool, handler func(req []byte) []byte) *mockDNSServer {
	t.Helper()

	var udpConn net.PacketConn
	var tcpLn net.Listener
	var err error

	for attempt := 0; attempt < 16; attempt++ {
		udpConn, err = net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		if !withTCP {
			break
		}
		tcpLn, err = net.Listen("tcp", udpConn.LocalAddr().String())
		if err == nil {
			break
		}
		_ = udpConn.Close()
		udpConn = nil
	}
	if udpConn == nil {
		t.Fatalf("failed to bind matching udp+tcp loopback port: %v", err)
	}

	srv := &mockDNSServer{
		addr:    udpConn.LocalAddr().String(),
		udpConn: udpConn,
		tcpLn:   tcpLn,
	}

	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		var buf [4096]byte
		for {
			n, peer, err := udpConn.ReadFrom(buf[:])
			if err != nil {
				return
			}
			srv.count.Add(1)
			reqCopy := slices.Clone(buf[:n])
			resp := handler(reqCopy)
			if resp != nil {
				_, _ = udpConn.WriteTo(resp, peer)
			}
		}
	}()

	if tcpLn != nil {
		srv.wg.Add(1)
		go func() {
			defer srv.wg.Done()
			for {
				conn, err := tcpLn.Accept()
				if err != nil {
					return
				}
				srv.wg.Add(1)
				go func(c net.Conn) {
					defer srv.wg.Done()
					defer c.Close()
					var lenBuf [2]byte
					if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
						return
					}
					msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
					req := make([]byte, msgLen)
					if _, err := io.ReadFull(c, req); err != nil {
						return
					}
					srv.count.Add(1)
					resp := handler(req)
					if resp == nil {
						return
					}
					frame := make([]byte, 2+len(resp))
					binary.BigEndian.PutUint16(frame[0:2], uint16(len(resp)))
					copy(frame[2:], resp)
					_, _ = c.Write(frame)
				}(conn)
			}
		}()
	}

	t.Cleanup(func() {
		_ = srv.udpConn.Close()
		if srv.tcpLn != nil {
			_ = srv.tcpLn.Close()
		}
		srv.wg.Wait()
	})
	return srv
}

func TestQTypeAndRcodeStrings(t *testing.T) {
	qtypes := map[QType]string{
		TypeA:      "A",
		TypeNS:     "NS",
		TypeCNAME:  "CNAME",
		TypeSOA:    "SOA",
		TypePTR:    "PTR",
		TypeTXT:    "TXT",
		TypeAAAA:   "AAAA",
		TypeHTTPS:  "HTTPS",
		QType(255): "TYPE255",
	}
	for qt, want := range qtypes {
		if got := qt.String(); got != want {
			t.Errorf("QType(%d).String() = %q, want %q", qt, got, want)
		}
	}

	rcodes := map[Rcode]string{
		RcodeNoError:  "NOERROR",
		RcodeFormErr:  "FORMERR",
		RcodeServFail: "SERVFAIL",
		RcodeNXDomain: "NXDOMAIN",
		RcodeRefused:  "REFUSED",
		Rcode(16):     "RCODE16",
	}
	for rc, want := range rcodes {
		if got := rc.String(); got != want {
			t.Errorf("Rcode(%d).String() = %q, want %q", rc, got, want)
		}
	}
}

func TestEncodeQuery(t *testing.T) {
	pkt, err := EncodeQuery(0x1234, "www.baidu.com", TypeA)
	if err != nil {
		t.Fatalf("EncodeQuery failed: %v", err)
	}
	pktTrailing, err := EncodeQuery(0x1234, "www.baidu.com.", TypeA)
	if err != nil {
		t.Fatalf("EncodeQuery trailing dot failed: %v", err)
	}
	if !slices.Equal(pkt, pktTrailing) {
		t.Fatalf("trailing dot produced different wire bytes")
	}

	if gotID := binary.BigEndian.Uint16(pkt[0:2]); gotID != 0x1234 {
		t.Fatalf("id = 0x%04x, want 0x1234", gotID)
	}
	if flags := binary.BigEndian.Uint16(pkt[2:4]); flags != 0x0100 {
		t.Fatalf("flags = 0x%04x, want 0x0100 (RD=1)", flags)
	}
	if qd := binary.BigEndian.Uint16(pkt[4:6]); qd != 1 {
		t.Fatalf("qdcount = %d, want 1", qd)
	}
	if ar := binary.BigEndian.Uint16(pkt[10:12]); ar != 1 {
		t.Fatalf("arcount = %d, want 1 (EDNS0 OPT)", ar)
	}

	optOffset := len(pkt) - 11
	if pkt[optOffset] != 0x00 {
		t.Fatalf("OPT name byte = 0x%02x, want 0x00", pkt[optOffset])
	}
	if optType := binary.BigEndian.Uint16(pkt[optOffset+1 : optOffset+3]); optType != 41 {
		t.Fatalf("OPT type = %d, want 41", optType)
	}
	if udpSize := binary.BigEndian.Uint16(pkt[optOffset+3 : optOffset+5]); udpSize != 1232 {
		t.Fatalf("OPT UDP payload size = %d, want 1232", udpSize)
	}

	rootPkt, err := EncodeQuery(0x55aa, ".", TypeNS)
	if err != nil {
		t.Fatalf("EncodeQuery root failed: %v", err)
	}
	if rootPkt[12] != 0x00 {
		t.Fatalf("root qname = 0x%02x, want 0x00", rootPkt[12])
	}
	if gotQType := QType(binary.BigEndian.Uint16(rootPkt[13:15])); gotQType != TypeNS {
		t.Fatalf("root qtype = %s, want NS", gotQType)
	}

	badNames := []string{
		"",
		"..",
		".example.com",
		"foo..bar.com",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 128) + "com",
	}
	for _, bad := range badNames {
		if _, err := EncodeQuery(1, bad, TypeA); !errors.Is(err, ErrInvalidQName) {
			t.Errorf("EncodeQuery(%q) err = %v, want ErrInvalidQName", bad, err)
		}
	}
}

func TestDecodeResponseRoundTripAndValidation(t *testing.T) {
	req, err := EncodeQuery(0xabcd, "dual.example.com", TypeA)
	if err != nil {
		t.Fatalf("EncodeQuery: %v", err)
	}

	cnameRData, err := encodeQName("target.example.com")
	if err != nil {
		t.Fatalf("encodeQName: %v", err)
	}
	v4 := netip.MustParseAddr("1.2.3.4").As4()
	v6 := netip.MustParseAddr("2001:db8::42").As16()

	resp := buildMockResponse(req, RcodeNoError, []mockRR{
		{nameCompressed: true, qtype: TypeCNAME, ttl: 300, rdata: cnameRData},
		{nameCompressed: true, qtype: TypeA, ttl: 60, rdata: v4[:]},
		{nameCompressed: true, qtype: TypeAAAA, ttl: 120, rdata: v6[:]},
	})

	got, err := DecodeResponse(resp, 0xabcd)
	if err != nil {
		t.Fatalf("DecodeResponse failed: %v", err)
	}
	if got.Rcode != RcodeNoError {
		t.Fatalf("Rcode = %s, want NOERROR", got.Rcode)
	}
	if got.AnswerCount != 3 {
		t.Fatalf("AnswerCount = %d, want 3", got.AnswerCount)
	}
	if got.MinTTL != 60 {
		t.Fatalf("MinTTL = %d, want 60", got.MinTTL)
	}
	if got.RawLen != len(resp) {
		t.Fatalf("RawLen = %d, want %d", got.RawLen, len(resp))
	}
	if len(got.IPs) != 2 || got.IPs[0] != netip.MustParseAddr("1.2.3.4") || got.IPs[1] != netip.MustParseAddr("2001:db8::42") {
		t.Fatalf("IPs = %v, want [1.2.3.4 2001:db8::42]", got.IPs)
	}

	t.Run("ttl_zero_truncated_chained_compression_and_edns_ext_rcode", func(t *testing.T) {
		subPtrName := []byte{3, 's', 'u', 'b', 0xc0, 0x0c}
		qEnd, _ := skipName(req, dnsHeaderSize)
		ans0Offset := qEnd + 4
		chainPtr := []byte{byte(0xc0 | (ans0Offset >> 8)), byte(ans0Offset & 0xff)}

		chained := buildMockResponse(req, RcodeNoError, []mockRR{
			{rawName: subPtrName, qtype: TypeA, ttl: 60, rdata: v4[:]},
			{rawName: chainPtr, qtype: TypeA, ttl: 0, rdata: v4[:]},
		}, func(pkt []byte) []byte {
			binary.BigEndian.PutUint16(pkt[10:12], 1)
			pkt = append(pkt, 0x00)
			pkt = binary.BigEndian.AppendUint16(pkt, uint16(typeOPT))
			pkt = binary.BigEndian.AppendUint16(pkt, 1232)
			pkt = binary.BigEndian.AppendUint32(pkt, 0x01000000)
			pkt = binary.BigEndian.AppendUint16(pkt, 0)
			return pkt
		})

		gotChained, err := DecodeResponse(chained, 0xabcd)
		if err != nil {
			t.Fatalf("DecodeResponse chained+EDNS: %v", err)
		}
		if gotChained.MinTTL != 0 {
			t.Fatalf("MinTTL = %d, want 0", gotChained.MinTTL)
		}
		if gotChained.Rcode != Rcode(16) {
			t.Fatalf("Rcode = %s (%d), want RCODE16", gotChained.Rcode, gotChained.Rcode)
		}
		if len(gotChained.IPs) != 2 {
			t.Fatalf("len(IPs) = %d, want 2", len(gotChained.IPs))
		}

		tcResp := buildMockResponse(req, RcodeNoError, nil, func(pkt []byte) []byte {
			flags := binary.BigEndian.Uint16(pkt[2:4]) | 0x0200
			binary.BigEndian.PutUint16(pkt[2:4], flags)
			return pkt
		})
		gotTC, err := DecodeResponse(tcResp, 0xabcd)
		if err != nil {
			t.Fatalf("DecodeResponse TC: %v", err)
		}
		if !gotTC.Truncated {
			t.Fatalf("Truncated = false, want true")
		}
	})

	t.Run("nxdomain_and_nodata", func(t *testing.T) {
		nxResp := buildMockResponse(req, RcodeNXDomain, nil)
		nxGot, err := DecodeResponse(nxResp, 0xabcd)
		if err != nil {
			t.Fatalf("DecodeResponse NXDOMAIN: %v", err)
		}
		if nxGot.Rcode != RcodeNXDomain || nxGot.AnswerCount != 0 || nxGot.MinTTL != 0 || len(nxGot.IPs) != 0 {
			t.Fatalf("unexpected NXDOMAIN result: %+v", nxGot)
		}

		noDataResp := buildMockResponse(req, RcodeNoError, nil)
		noDataGot, err := DecodeResponse(noDataResp, 0xabcd)
		if err != nil {
			t.Fatalf("DecodeResponse NODATA: %v", err)
		}
		if noDataGot.Rcode != RcodeNoError || noDataGot.AnswerCount != 0 || len(noDataGot.IPs) != 0 {
			t.Fatalf("unexpected NODATA result: %+v", noDataGot)
		}
	})

	t.Run("id_mismatch_rejected", func(t *testing.T) {
		if _, err := DecodeResponse(resp, 0x9999); !errors.Is(err, ErrIDMismatch) {
			t.Fatalf("err = %v, want ErrIDMismatch", err)
		}
	})

	t.Run("short_and_non_response_rejected", func(t *testing.T) {
		if _, err := DecodeResponse([]byte{1, 2, 3}, 1); !errors.Is(err, ErrShortPacket) {
			t.Fatalf("short packet err = %v, want ErrShortPacket", err)
		}
		if _, err := DecodeResponse(req, 0xabcd); !errors.Is(err, ErrNotResponse) {
			t.Fatalf("query packet err = %v, want ErrNotResponse", err)
		}
	})

	t.Run("compression_loops_rejected", func(t *testing.T) {
		selfLoop := make([]byte, 18)
		binary.BigEndian.PutUint16(selfLoop[0:2], 0x1111)
		binary.BigEndian.PutUint16(selfLoop[2:4], 0x8180)
		binary.BigEndian.PutUint16(selfLoop[4:6], 1)
		selfLoop[12] = 0xc0
		selfLoop[13] = 0x0c
		if _, err := DecodeResponse(selfLoop, 0x1111); !errors.Is(err, ErrCompressionLoop) {
			t.Fatalf("self-loop err = %v, want ErrCompressionLoop", err)
		}

		mutualLoop := make([]byte, 20)
		binary.BigEndian.PutUint16(mutualLoop[0:2], 0x2222)
		binary.BigEndian.PutUint16(mutualLoop[2:4], 0x8180)
		binary.BigEndian.PutUint16(mutualLoop[4:6], 1)
		mutualLoop[12], mutualLoop[13] = 0xc0, 0x0e
		mutualLoop[14], mutualLoop[15] = 0xc0, 0x0c
		if _, err := DecodeResponse(mutualLoop, 0x2222); !errors.Is(err, ErrCompressionLoop) {
			t.Fatalf("mutual-loop err = %v, want ErrCompressionLoop", err)
		}

		labelLoop := make([]byte, 20)
		binary.BigEndian.PutUint16(labelLoop[0:2], 0x3333)
		binary.BigEndian.PutUint16(labelLoop[2:4], 0x8180)
		binary.BigEndian.PutUint16(labelLoop[4:6], 1)
		labelLoop[12], labelLoop[13], labelLoop[14], labelLoop[15] = 0x01, 'a', 0xc0, 0x0c
		if _, err := DecodeResponse(labelLoop, 0x3333); !errors.Is(err, ErrCompressionLoop) {
			t.Fatalf("label-loop err = %v, want ErrCompressionLoop", err)
		}
	})

	t.Run("header_pointer_and_bad_rdata_rejected", func(t *testing.T) {
		badPtr := make([]byte, 18)
		binary.BigEndian.PutUint16(badPtr[0:2], 0x4444)
		binary.BigEndian.PutUint16(badPtr[2:4], 0x8180)
		binary.BigEndian.PutUint16(badPtr[4:6], 1)
		badPtr[12], badPtr[13] = 0xc0, 0x00
		if _, err := DecodeResponse(badPtr, 0x4444); !errors.Is(err, ErrInvalidPacket) {
			t.Fatalf("header pointer err = %v, want ErrInvalidPacket", err)
		}

		badARData := buildMockResponse(req, RcodeNoError, []mockRR{
			{nameCompressed: true, qtype: TypeA, ttl: 10, rdata: []byte{1, 2, 3}},
		})
		if _, err := DecodeResponse(badARData, 0xabcd); !errors.Is(err, ErrInvalidPacket) {
			t.Fatalf("bad A rdata err = %v, want ErrInvalidPacket", err)
		}
	})
}

func TestExchangeUDPAndTCP(t *testing.T) {
	v4 := netip.MustParseAddr("220.181.38.148").As4()
	v6 := netip.MustParseAddr("240e::8888").As16()
	nsRData, _ := encodeQName("a.root-servers.net")

	srv := startMockDNSServer(t, true, func(req []byte) []byte {
		qname, qtype, ok := parseMockQuestion(req)
		if !ok {
			return nil
		}
		if qname == "badid.test" {
			resp := buildMockResponse(req, RcodeNoError, []mockRR{{nameCompressed: true, qtype: TypeA, ttl: 10, rdata: v4[:]}})
			resp[0] ^= 0xff
			return resp
		}
		switch {
		case qname == "." && qtype == TypeNS:
			return buildMockResponse(req, RcodeNoError, []mockRR{{nameCompressed: true, qtype: TypeNS, ttl: 3600, rdata: nsRData}})
		case qtype == TypeA:
			return buildMockResponse(req, RcodeNoError, []mockRR{{nameCompressed: true, qtype: TypeA, ttl: 90, rdata: v4[:]}})
		case qtype == TypeAAAA:
			return buildMockResponse(req, RcodeNoError, []mockRR{{nameCompressed: true, qtype: TypeAAAA, ttl: 45, rdata: v6[:]}})
		default:
			return buildMockResponse(req, RcodeNXDomain, nil)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	udpRes, err := ExchangeUDP(ctx, srv.addr, "www.baidu.com", TypeA)
	if err != nil {
		t.Fatalf("ExchangeUDP A: %v", err)
	}
	if udpRes.Rcode != RcodeNoError || len(udpRes.IPs) != 1 || udpRes.IPs[0] != netip.MustParseAddr("220.181.38.148") || udpRes.MinTTL != 90 {
		t.Fatalf("unexpected UDP A result: %+v", udpRes)
	}

	tcpRes, err := ExchangeTCP(ctx, srv.addr, "www.baidu.com", TypeAAAA)
	if err != nil {
		t.Fatalf("ExchangeTCP AAAA: %v", err)
	}
	if tcpRes.Rcode != RcodeNoError || len(tcpRes.IPs) != 1 || tcpRes.IPs[0] != netip.MustParseAddr("240e::8888") || tcpRes.MinTTL != 45 {
		t.Fatalf("unexpected TCP AAAA result: %+v", tcpRes)
	}

	rootRes, err := ExchangeUDP(ctx, srv.addr, ".", TypeNS)
	if err != nil {
		t.Fatalf("ExchangeUDP root NS: %v", err)
	}
	if rootRes.Rcode != RcodeNoError || rootRes.AnswerCount != 1 {
		t.Fatalf("unexpected root NS result: %+v", rootRes)
	}

	if _, err := ExchangeUDP(ctx, srv.addr, "badid.test", TypeA); !errors.Is(err, ErrIDMismatch) {
		t.Fatalf("badid.test err = %v, want ErrIDMismatch", err)
	}
}

func TestRunSelfTestPassAndQuickModes(t *testing.T) {
	loopbackIP := netip.MustParseAddr("127.0.0.1").As4()
	var sawRootNS atomic.Bool
	unboundSrv := startMockDNSServer(t, false, func(req []byte) []byte {
		qname, qtype, ok := parseMockQuestion(req)
		if !ok {
			return nil
		}
		if qname == "." && qtype == TypeNS {
			sawRootNS.Store(true)
			return buildMockResponse(req, RcodeRefused, nil)
		}
		if qname != "localhost" || qtype != TypeA {
			return buildMockResponse(req, RcodeRefused, nil)
		}
		return buildMockResponse(req, RcodeNoError, []mockRR{
			{nameCompressed: true, qtype: TypeA, ttl: 10800, rdata: loopbackIP[:]},
		})
	})

	cnIP := netip.MustParseAddr("220.181.38.148").As4()
	overseasIP := netip.MustParseAddr("1.1.1.1").As4()

	var mu sync.Mutex
	negCache := make(map[string]bool)

	targetSrv := startMockDNSServer(t, true, func(req []byte) []byte {
		qname, qtype, ok := parseMockQuestion(req)
		if !ok {
			return nil
		}
		switch {
		case qname == "www.baidu.com" && qtype == TypeA:
			return buildMockResponse(req, RcodeNoError, []mockRR{{nameCompressed: true, qtype: TypeA, ttl: 60, rdata: cnIP[:]}})
		case qname == "cloudflare.com" && qtype == TypeA:
			return buildMockResponse(req, RcodeNoError, []mockRR{{nameCompressed: true, qtype: TypeA, ttl: 60, rdata: overseasIP[:]}})
		case qname == "www.baidu.com" && (qtype == TypeAAAA || qtype == TypeHTTPS):
			return buildMockResponse(req, RcodeNoError, nil)
		case strings.HasPrefix(qname, "nx-"):
			mu.Lock()
			cached := negCache[qname]
			if !cached {
				negCache[qname] = true
			}
			mu.Unlock()
			if !cached {
				time.Sleep(40 * time.Millisecond)
			}
			return buildMockResponse(req, RcodeNXDomain, nil)
		default:
			return buildMockResponse(req, RcodeNXDomain, nil)
		}
	})

	opts := DefaultSelfTestOptions(targetSrv.addr)
	opts.UnboundAddr = unboundSrv.addr
	opts.ExpectIPv6Blocked = true
	opts.ExpectHTTPSBlocked = true
	opts.NegCacheMaxLatency = 25 * time.Millisecond

	report := RunSelfTest(context.Background(), opts)
	if !report.Passed {
		t.Fatalf("expected full self-test PASS, got FAIL:\n%s", report.FormatText())
	}

	wantChecks := []string{
		"unbound_alive",
		"cn_resolution",
		"overseas_resolution",
		"negative_cache_fastpath",
		"ipv6_policy",
		"https_qtype_policy",
		"tcp_listener",
	}
	if len(report.Checks) != len(wantChecks) {
		t.Fatalf("got %d checks, want %d:\n%s", len(report.Checks), len(wantChecks), report.FormatText())
	}
	for i, wantName := range wantChecks {
		if report.Checks[i].Name != wantName || !report.Checks[i].Passed {
			t.Errorf("check[%d] = %+v, want name=%s passed=true", i, report.Checks[i], wantName)
		}
	}
	if report.Checks[3].Latency > 25*time.Millisecond {
		t.Errorf("negative_cache_fastpath warm latency = %s, want <= 25ms", report.Checks[3].Latency)
	}
	if !strings.Contains(report.FormatText(), "Self-Test: PASS") {
		t.Errorf("FormatText missing PASS header:\n%s", report.FormatText())
	}
	if sawRootNS.Load() {
		t.Errorf("checkUnboundAlive unexpectedly queried . NS instead of localhost. A")
	}

	quickOpts := opts
	quickOpts.Quick = true
	quickReport := RunSelfTest(context.Background(), quickOpts)
	if !quickReport.Passed || len(quickReport.Checks) != 2 {
		t.Fatalf("expected quick self-test PASS with 2 checks, got:\n%s", quickReport.FormatText())
	}

	skipOverseas := opts
	skipOverseas.OverseasDomain = ""
	skipReport := RunSelfTest(context.Background(), skipOverseas)
	if !skipReport.Passed {
		t.Fatalf("expected skip-overseas self-test PASS, got:\n%s", skipReport.FormatText())
	}
	for _, c := range skipReport.Checks {
		if c.Name == "overseas_resolution" {
			t.Errorf("overseas_resolution should be skipped when OverseasDomain is empty")
		}
	}
}

func TestRunSelfTestFailureModes(t *testing.T) {
	cnIP := netip.MustParseAddr("220.181.38.148").As4()
	leakedV6 := netip.MustParseAddr("240e::1").As16()

	findCheck := func(t *testing.T, report SelfTestReport, name string) CheckResult {
		t.Helper()
		for _, c := range report.Checks {
			if c.Name == name {
				return c
			}
		}
		t.Fatalf("check %q not found in report:\n%s", name, report.FormatText())
		return CheckResult{}
	}

	t.Run("slow_uncached_second_nxdomain_fails", func(t *testing.T) {
		srv := startMockDNSServer(t, true, func(req []byte) []byte {
			qname, qtype, _ := parseMockQuestion(req)
			if strings.HasPrefix(qname, "nx-") {
				time.Sleep(40 * time.Millisecond)
				return buildMockResponse(req, RcodeNXDomain, nil)
			}
			if qtype == TypeA {
				return buildMockResponse(req, RcodeNoError, []mockRR{{nameCompressed: true, qtype: TypeA, ttl: 60, rdata: cnIP[:]}})
			}
			return buildMockResponse(req, RcodeNoError, nil)
		})

		opts := SelfTestOptions{
			TargetAddr:         srv.addr,
			CNDomain:           "www.baidu.com",
			NXDomain:           "nx-uncached.invalid",
			Timeout:            2 * time.Second,
			NegCacheMaxLatency: 25 * time.Millisecond,
		}
		report := RunSelfTest(context.Background(), opts)
		if report.Passed {
			t.Fatalf("expected FAIL on uncached NXDOMAIN, got PASS:\n%s", report.FormatText())
		}
		neg := findCheck(t, report, "negative_cache_fastpath")
		if neg.Passed {
			t.Fatalf("expected negative_cache_fastpath to FAIL, got %+v", neg)
		}
		if cn := findCheck(t, report, "cn_resolution"); !cn.Passed {
			t.Fatalf("expected cn_resolution to PASS, got %+v", cn)
		}
	})

	t.Run("leaked_aaaa_fails_ipv6_policy", func(t *testing.T) {
		srv := startMockDNSServer(t, true, func(req []byte) []byte {
			qname, qtype, _ := parseMockQuestion(req)
			switch {
			case strings.HasPrefix(qname, "nx-"):
				return buildMockResponse(req, RcodeNXDomain, nil)
			case qtype == TypeAAAA:
				return buildMockResponse(req, RcodeNoError, []mockRR{{nameCompressed: true, qtype: TypeAAAA, ttl: 60, rdata: leakedV6[:]}})
			case qtype == TypeA:
				return buildMockResponse(req, RcodeNoError, []mockRR{{nameCompressed: true, qtype: TypeA, ttl: 60, rdata: cnIP[:]}})
			default:
				return buildMockResponse(req, RcodeNoError, nil)
			}
		})

		opts := SelfTestOptions{
			TargetAddr:        srv.addr,
			CNDomain:          "www.baidu.com",
			ExpectIPv6Blocked: true,
			Timeout:           2 * time.Second,
		}
		report := RunSelfTest(context.Background(), opts)
		if report.Passed {
			t.Fatalf("expected FAIL on leaked AAAA, got PASS:\n%s", report.FormatText())
		}
		v6Check := findCheck(t, report, "ipv6_policy")
		if v6Check.Passed {
			t.Fatalf("expected ipv6_policy to FAIL, got %+v", v6Check)
		}
	})

	t.Run("leaked_https_fails_https_qtype_policy", func(t *testing.T) {
		srv := startMockDNSServer(t, true, func(req []byte) []byte {
			qname, qtype, _ := parseMockQuestion(req)
			switch {
			case strings.HasPrefix(qname, "nx-"):
				return buildMockResponse(req, RcodeNXDomain, nil)
			case qtype == TypeHTTPS:
				return buildMockResponse(req, RcodeNoError, []mockRR{{nameCompressed: true, qtype: TypeHTTPS, ttl: 60, rdata: []byte{0, 1, 0}}})
			case qtype == TypeA:
				return buildMockResponse(req, RcodeNoError, []mockRR{{nameCompressed: true, qtype: TypeA, ttl: 60, rdata: cnIP[:]}})
			default:
				return buildMockResponse(req, RcodeNoError, nil)
			}
		})

		opts := SelfTestOptions{
			TargetAddr:         srv.addr,
			CNDomain:           "www.baidu.com",
			ExpectHTTPSBlocked: true,
			Timeout:            2 * time.Second,
		}
		report := RunSelfTest(context.Background(), opts)
		if report.Passed {
			t.Fatalf("expected FAIL on leaked HTTPS record, got PASS:\n%s", report.FormatText())
		}
		httpsCheck := findCheck(t, report, "https_qtype_policy")
		if httpsCheck.Passed {
			t.Fatalf("expected https_qtype_policy to FAIL, got %+v", httpsCheck)
		}
	})

	t.Run("servfail_fails_cn_resolution", func(t *testing.T) {
		srv := startMockDNSServer(t, true, func(req []byte) []byte {
			qname, _, _ := parseMockQuestion(req)
			if qname == "www.baidu.com" {
				return buildMockResponse(req, RcodeServFail, nil)
			}
			return buildMockResponse(req, RcodeNXDomain, nil)
		})

		opts := SelfTestOptions{
			TargetAddr: srv.addr,
			CNDomain:   "www.baidu.com",
			Timeout:    2 * time.Second,
		}
		report := RunSelfTest(context.Background(), opts)
		if report.Passed {
			t.Fatalf("expected FAIL on SERVFAIL, got PASS:\n%s", report.FormatText())
		}
		cnCheck := findCheck(t, report, "cn_resolution")
		if cnCheck.Passed {
			t.Fatalf("expected cn_resolution to FAIL on SERVFAIL, got %+v", cnCheck)
		}

		quickOpts := opts
		quickOpts.Quick = true
		quickReport := RunSelfTest(context.Background(), quickOpts)
		if quickReport.Passed {
			t.Fatalf("expected Quick mode to FAIL on SERVFAIL, got PASS:\n%s", quickReport.FormatText())
		}
	})

	t.Run("dnssec_validation_passes_on_servfail_and_fails_on_noerror", func(t *testing.T) {
		badSigIP := netip.MustParseAddr("198.51.100.10").As4()
		var dnssecRcode atomic.Uint32
		dnssecRcode.Store(uint32(RcodeServFail))

		srv := startMockDNSServer(t, true, func(req []byte) []byte {
			qname, qtype, _ := parseMockQuestion(req)
			switch {
			case qname == "dnssec-failed.org" && qtype == TypeA:
				rc := Rcode(dnssecRcode.Load())
				if rc == RcodeNoError {
					return buildMockResponse(req, RcodeNoError, []mockRR{
						{nameCompressed: true, qtype: TypeA, ttl: 60, rdata: badSigIP[:]},
					})
				}
				return buildMockResponse(req, rc, nil)
			case strings.HasPrefix(qname, "nx-"):
				return buildMockResponse(req, RcodeNXDomain, nil)
			case qtype == TypeA:
				return buildMockResponse(req, RcodeNoError, []mockRR{
					{nameCompressed: true, qtype: TypeA, ttl: 60, rdata: cnIP[:]},
				})
			default:
				return buildMockResponse(req, RcodeNoError, nil)
			}
		})

		opts := SelfTestOptions{
			TargetAddr:      srv.addr,
			CNDomain:        "www.baidu.com",
			DNSSECBadDomain: "dnssec-failed.org",
			Timeout:         2 * time.Second,
		}

		passReport := RunSelfTest(context.Background(), opts)
		if !passReport.Passed {
			t.Fatalf("expected PASS when DNSSECBadDomain returns SERVFAIL, got FAIL:\n%s", passReport.FormatText())
		}
		if c := findCheck(t, passReport, "dnssec_validation"); !c.Passed {
			t.Fatalf("expected dnssec_validation PASS on SERVFAIL, got %+v", c)
		}

		dnssecRcode.Store(uint32(RcodeNoError))
		failNoErr := RunSelfTest(context.Background(), opts)
		if failNoErr.Passed {
			t.Fatalf("expected FAIL when DNSSECBadDomain returns NOERROR, got PASS:\n%s", failNoErr.FormatText())
		}
		if c := findCheck(t, failNoErr, "dnssec_validation"); c.Passed {
			t.Fatalf("expected dnssec_validation FAIL on NOERROR, got %+v", c)
		}

		dnssecRcode.Store(uint32(RcodeNXDomain))
		failNX := RunSelfTest(context.Background(), opts)
		if failNX.Passed {
			t.Fatalf("expected FAIL when DNSSECBadDomain returns NXDOMAIN, got PASS:\n%s", failNX.FormatText())
		}
		if c := findCheck(t, failNX, "dnssec_validation"); c.Passed {
			t.Fatalf("expected dnssec_validation FAIL on NXDOMAIN, got %+v", c)
		}
	})
}

func TestRunBenchmarkWorkloadsAndAggregation(t *testing.T) {
	cnIP := netip.MustParseAddr("220.181.38.148").As4()

	if !DefaultBenchOptions("127.0.0.1:53", WorkloadWarm).Warmup ||
		!DefaultBenchOptions("127.0.0.1:53", WorkloadNXDomain).Warmup ||
		!DefaultBenchOptions("127.0.0.1:53", WorkloadNoData).Warmup ||
		DefaultBenchOptions("127.0.0.1:53", WorkloadMixed).Warmup {
		t.Fatalf("unexpected DefaultBenchOptions Warmup defaults")
	}

	modes := []struct {
		mode      WorkloadMode
		warmup    bool
		wantNoErr bool
		wantNXDom bool
	}{
		{mode: WorkloadWarm, warmup: true, wantNoErr: true},
		{mode: WorkloadNXDomain, warmup: true, wantNXDom: true},
		{mode: WorkloadNoData, warmup: true, wantNoErr: true},
		{mode: WorkloadMixed, warmup: false, wantNoErr: true, wantNXDom: true},
	}

	for _, tc := range modes {
		t.Run(string(tc.mode), func(t *testing.T) {
			srv := startMockDNSServer(t, false, func(req []byte) []byte {
				qname, qtype, ok := parseMockQuestion(req)
				if !ok {
					return nil
				}
				if strings.HasSuffix(qname, ".invalid") {
					return buildMockResponse(req, RcodeNXDomain, nil)
				}
				if qtype == TypeAAAA || qtype == TypeHTTPS {
					return buildMockResponse(req, RcodeNoError, nil)
				}
				return buildMockResponse(req, RcodeNoError, []mockRR{
					{nameCompressed: true, qtype: TypeA, ttl: 60, rdata: cnIP[:]},
				})
			})

			defaultQueries, err := DefaultQueriesForWorkload(tc.mode)
			if err != nil {
				t.Fatalf("DefaultQueriesForWorkload: %v", err)
			}

			opts := BenchOptions{
				TargetAddr:  srv.addr,
				Workload:    tc.mode,
				Concurrency: 4,
				Duration:    100 * time.Millisecond,
				Runs:        3,
				Timeout:     1 * time.Second,
				Warmup:      tc.warmup,
			}

			report, err := RunBenchmark(context.Background(), opts)
			if err != nil {
				t.Fatalf("RunBenchmark(%s) error: %v", tc.mode, err)
			}
			if len(report.Runs) != 3 {
				t.Fatalf("len(Runs) = %d, want 3", len(report.Runs))
			}
			if report.TotalErrors != 0 {
				t.Fatalf("TotalErrors = %d, want 0", report.TotalErrors)
			}

			var sumTotal int64
			qpsVals := make([]float64, len(report.Runs))
			p50Vals := make([]time.Duration, len(report.Runs))
			p95Vals := make([]time.Duration, len(report.Runs))
			p99Vals := make([]time.Duration, len(report.Runs))

			for i, run := range report.Runs {
				if run.RunIndex != i+1 {
					t.Errorf("run[%d].RunIndex = %d, want %d", i, run.RunIndex, i+1)
				}
				if run.Total == 0 || run.Succeeded != run.Total || run.Errors != 0 {
					t.Errorf("run[%d] unexpected counts: total=%d ok=%d err=%d", i, run.Total, run.Succeeded, run.Errors)
				}
				if run.QPS <= 0 {
					t.Errorf("run[%d].QPS = %f, want > 0", i, run.QPS)
				}
				if !(run.P50 <= run.P90 && run.P90 <= run.P95 && run.P95 <= run.P99 && run.P99 <= run.Max) {
					t.Errorf("run[%d] percentiles not monotonic: p50=%s p90=%s p95=%s p99=%s max=%s", i, run.P50, run.P90, run.P95, run.P99, run.Max)
				}
				if tc.wantNoErr && run.RCodes[RcodeNoError] == 0 {
					t.Errorf("run[%d] expected NOERROR counts > 0, got %v", i, run.RCodes)
				}
				if tc.wantNXDom && run.RCodes[RcodeNXDomain] == 0 {
					t.Errorf("run[%d] expected NXDOMAIN counts > 0, got %v", i, run.RCodes)
				}
				var rcodeSum int64
				for _, c := range run.RCodes {
					rcodeSum += c
				}
				if rcodeSum != run.Total {
					t.Errorf("run[%d] rcode sum %d != total %d", i, rcodeSum, run.Total)
				}
				sumTotal += run.Total
				qpsVals[i] = run.QPS
				p50Vals[i] = run.P50
				p95Vals[i] = run.P95
				p99Vals[i] = run.P99
			}

			expectedServerHits := sumTotal
			if tc.warmup {
				expectedServerHits += int64(len(defaultQueries))
			}
			if gotHits := srv.count.Load(); gotHits != expectedServerHits {
				t.Errorf("server observed %d queries, want exact %d (sumTotal=%d, warmup=%v)", gotHits, expectedServerHits, sumTotal, tc.warmup)
			}

			if !(report.MinQPS <= report.MedianQPS && report.MedianQPS <= report.MaxQPS) {
				t.Errorf("QPS summary invalid: min=%.1f median=%.1f max=%.1f", report.MinQPS, report.MedianQPS, report.MaxQPS)
			}
			if report.MedianQPS != medianFloat64(qpsVals) {
				t.Errorf("MedianQPS = %.3f, want %.3f", report.MedianQPS, medianFloat64(qpsVals))
			}
			if report.MedianP50 != medianDuration(p50Vals) || report.MedianP95 != medianDuration(p95Vals) || report.MedianP99 != medianDuration(p99Vals) {
				t.Errorf("median latencies mismatch: got (%s,%s,%s)", report.MedianP50, report.MedianP95, report.MedianP99)
			}

			text := report.FormatText()
			if !strings.Contains(text, "DNS Benchmark:") || !strings.Contains(text, string(tc.mode)) {
				t.Errorf("unexpected FormatText output:\n%s", text)
			}

			rawJSON, err := report.FormatJSON()
			if err != nil {
				t.Fatalf("FormatJSON failed: %v", err)
			}
			var decoded BenchReport
			if err := json.Unmarshal(rawJSON, &decoded); err != nil {
				t.Fatalf("FormatJSON invalid JSON: %v\n%s", err, rawJSON)
			}
			if decoded.Workload != report.Workload || len(decoded.Runs) != len(report.Runs) || decoded.TotalErrors != report.TotalErrors {
				t.Errorf("JSON round-trip mismatch: got %+v", decoded)
			}
		})
	}
}

func TestRunBenchmarkFailingServersCountErrors(t *testing.T) {
	t.Run("servfail_responses_counted_as_errors", func(t *testing.T) {
		srv := startMockDNSServer(t, false, func(req []byte) []byte {
			return buildMockResponse(req, RcodeServFail, nil)
		})
		report, err := RunBenchmark(context.Background(), BenchOptions{
			TargetAddr:  srv.addr,
			Workload:    WorkloadWarm,
			Concurrency: 2,
			Duration:    80 * time.Millisecond,
			Runs:        2,
			Timeout:     500 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("RunBenchmark: %v", err)
		}
		if report.TotalErrors == 0 {
			t.Fatalf("expected non-zero TotalErrors on SERVFAIL server")
		}
		for _, run := range report.Runs {
			if run.Total == 0 || run.Errors != run.Total || run.Succeeded != 0 {
				t.Errorf("run %d: total=%d ok=%d err=%d, want all errors", run.RunIndex, run.Total, run.Succeeded, run.Errors)
			}
			if run.RCodes[RcodeServFail] != run.Total {
				t.Errorf("run %d: SERVFAIL count = %d, want %d", run.RunIndex, run.RCodes[RcodeServFail], run.Total)
			}
			if run.QPS != 0 {
				t.Errorf("run %d: QPS = %f, want 0 when all responses are SERVFAIL", run.RunIndex, run.QPS)
			}
		}
	})

	t.Run("malformed_packets_counted_as_errors", func(t *testing.T) {
		srv := startMockDNSServer(t, false, func(req []byte) []byte {
			return []byte{0xde, 0xad, 0xbe}
		})
		report, err := RunBenchmark(context.Background(), BenchOptions{
			TargetAddr:  srv.addr,
			Workload:    WorkloadWarm,
			Concurrency: 2,
			Duration:    80 * time.Millisecond,
			Runs:        1,
			Timeout:     500 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("RunBenchmark: %v", err)
		}
		if report.TotalErrors == 0 || report.Runs[0].Succeeded != 0 || report.Runs[0].Errors != report.Runs[0].Total {
			t.Fatalf("expected all malformed responses counted as errors, got %+v", report.Runs[0])
		}
	})

	t.Run("timeouts_counted_as_errors", func(t *testing.T) {
		srv := startMockDNSServer(t, false, func(req []byte) []byte {
			return nil
		})
		report, err := RunBenchmark(context.Background(), BenchOptions{
			TargetAddr:  srv.addr,
			Workload:    WorkloadWarm,
			Concurrency: 2,
			Duration:    70 * time.Millisecond,
			Runs:        1,
			Timeout:     25 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("RunBenchmark: %v", err)
		}
		if report.TotalErrors == 0 || report.Runs[0].Succeeded != 0 || report.Runs[0].Errors != report.Runs[0].Total {
			t.Fatalf("expected all timeouts counted as errors, got %+v", report.Runs[0])
		}
	})

	t.Run("context_cancellation_aborts_cleanly", func(t *testing.T) {
		srv := startMockDNSServer(t, false, func(req []byte) []byte {
			return nil
		})
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err := RunBenchmark(ctx, BenchOptions{
			TargetAddr:  srv.addr,
			Workload:    WorkloadWarm,
			Concurrency: 4,
			Duration:    5 * time.Second,
			Runs:        3,
			Timeout:     2 * time.Second,
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("cancellation took %s, expected prompt abort", elapsed)
		}
	})

	t.Run("closed_udp_port_backs_off_and_cancels_promptly", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		closedAddr := pc.LocalAddr().String()
		if err := pc.Close(); err != nil {
			t.Fatalf("close udp: %v", err)
		}

		report, err := RunBenchmark(context.Background(), BenchOptions{
			TargetAddr:  closedAddr,
			Workload:    WorkloadWarm,
			Concurrency: 2,
			Duration:    100 * time.Millisecond,
			Runs:        1,
			Timeout:     50 * time.Millisecond,
			Warmup:      false,
		})
		if err != nil {
			t.Fatalf("RunBenchmark against closed port: %v", err)
		}
		if len(report.Runs) != 1 {
			t.Fatalf("len(Runs) = %d, want 1", len(report.Runs))
		}
		run := report.Runs[0]
		if run.Total == 0 || run.Succeeded != 0 || run.Errors != run.Total {
			t.Fatalf("expected all attempts to error on closed port, got total=%d ok=%d err=%d", run.Total, run.Succeeded, run.Errors)
		}
		if run.Total > 300 {
			t.Fatalf("closed-port benchmark spun excessively: total=%d over %s with 2 workers (want <= 300)", run.Total, run.Elapsed)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		cancelStart := time.Now()
		_, err = RunBenchmark(ctx, BenchOptions{
			TargetAddr:  closedAddr,
			Workload:    WorkloadWarm,
			Concurrency: 2,
			Duration:    5 * time.Second,
			Runs:        2,
			Timeout:     2 * time.Second,
			Warmup:      false,
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("closed-port cancel err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed := time.Since(cancelStart); elapsed > 500*time.Millisecond {
			t.Fatalf("closed-port cancellation took %s, expected prompt abort", elapsed)
		}
	})

	t.Run("immediate_econnrefused_backoff_bounds_attempts_and_cancels", func(t *testing.T) {
		for _, failOnWrite := range []bool{false, true} {
			name := "read_econnrefused"
			if failOnWrite {
				name = "write_econnrefused"
			}
			t.Run(name, func(t *testing.T) {
				origDial := dialBenchUDP
				t.Cleanup(func() { dialBenchUDP = origDial })
				dialBenchUDP = func(udpAddr *net.UDPAddr) (net.Conn, error) {
					op := "read"
					if failOnWrite {
						op = "write"
					}
					return &immediateErrConn{
						err:         &net.OpError{Op: op, Net: "udp", Err: syscall.ECONNREFUSED},
						failOnWrite: failOnWrite,
					}, nil
				}

				report, err := RunBenchmark(context.Background(), BenchOptions{
					TargetAddr:  "127.0.0.1:5353",
					Workload:    WorkloadWarm,
					Concurrency: 2,
					Duration:    100 * time.Millisecond,
					Runs:        1,
					Timeout:     500 * time.Millisecond,
					Warmup:      false,
				})
				if err != nil {
					t.Fatalf("RunBenchmark: %v", err)
				}
				run := report.Runs[0]
				if run.Total == 0 || run.Succeeded != 0 || run.Errors != run.Total {
					t.Fatalf("expected all errors, got total=%d ok=%d err=%d", run.Total, run.Succeeded, run.Errors)
				}
				if run.Total > 260 {
					t.Fatalf("immediate ECONNREFUSED spun excessively: total=%d over %s with 2 workers (want <= 260)", run.Total, run.Elapsed)
				}

				ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
				defer cancel()

				cancelStart := time.Now()
				_, err = RunBenchmark(ctx, BenchOptions{
					TargetAddr:  "127.0.0.1:5353",
					Workload:    WorkloadWarm,
					Concurrency: 2,
					Duration:    5 * time.Second,
					Runs:        2,
					Timeout:     2 * time.Second,
					Warmup:      false,
				})
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("cancel err = %v, want context.DeadlineExceeded", err)
				}
				if elapsed := time.Since(cancelStart); elapsed > 500*time.Millisecond {
					t.Fatalf("cancellation took %s, expected prompt abort", elapsed)
				}
			})
		}
	})
}

type immediateErrConn struct {
	err         error
	failOnWrite bool
}

func (c *immediateErrConn) Read([]byte) (int, error) { return 0, c.err }
func (c *immediateErrConn) Write(b []byte) (int, error) {
	if c.failOnWrite {
		return 0, c.err
	}
	return len(b), nil
}
func (c *immediateErrConn) Close() error                     { return nil }
func (c *immediateErrConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *immediateErrConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (c *immediateErrConn) SetDeadline(time.Time) error      { return nil }
func (c *immediateErrConn) SetReadDeadline(time.Time) error  { return nil }
func (c *immediateErrConn) SetWriteDeadline(time.Time) error { return nil }

func TestProbeReviewRegressions(t *testing.T) {
	t.Run("quick_check_rejects_refused", func(t *testing.T) {
		srv := startMockDNSServer(t, false, func(req []byte) []byte {
			return buildMockResponse(req, RcodeRefused, nil)
		})

		report := RunSelfTest(context.Background(), SelfTestOptions{
			TargetAddr: srv.addr,
			Quick:      true,
			CNDomain:   "localhost.",
			Timeout:    time.Second,
		})
		if report.Passed {
			t.Fatalf("test --quick must fail on REFUSED, got PASS:\n%s", report.FormatText())
		}
	})

	t.Run("dnssec_check_probes_target_end_to_end_and_unbound_directly", func(t *testing.T) {
		var unboundSawBad atomic.Bool
		var frontendSawBad atomic.Bool
		var frontendLeakNoError atomic.Bool

		unboundSrv := startMockDNSServer(t, false, func(req []byte) []byte {
			qname, _, ok := parseMockQuestion(req)
			if !ok {
				return nil
			}
			if qname == "dnssec-failed.org" {
				unboundSawBad.Store(true)
				return buildMockResponse(req, RcodeServFail, nil)
			}
			return buildMockResponse(req, RcodeNoError, []mockRR{{qtype: TypeA, ttl: 60, rdata: []byte{127, 0, 0, 1}}})
		})

		frontendSrv := startMockDNSServer(t, true, func(req []byte) []byte {
			qname, qtype, ok := parseMockQuestion(req)
			if !ok {
				return nil
			}
			if qname == "dnssec-failed.org" {
				frontendSawBad.Store(true)
				if frontendLeakNoError.Load() {
					return buildMockResponse(req, RcodeNoError, []mockRR{{qtype: TypeA, ttl: 60, rdata: []byte{192, 0, 2, 1}}})
				}
				return buildMockResponse(req, RcodeServFail, nil)
			}
			if strings.HasPrefix(qname, "nx-probe-") {
				return buildMockResponse(req, RcodeNXDomain, nil)
			}
			if qtype == TypeAAAA || qtype == TypeHTTPS {
				return buildMockResponse(req, RcodeNoError, nil)
			}
			return buildMockResponse(req, RcodeNoError, []mockRR{{qtype: TypeA, ttl: 60, rdata: []byte{192, 0, 2, 2}}})
		})

		baseOpts := SelfTestOptions{
			TargetAddr:         frontendSrv.addr,
			UnboundAddr:        unboundSrv.addr,
			CNDomain:           "cn.example",
			OverseasDomain:     "overseas.example",
			DNSSECBadDomain:    "dnssec-failed.org",
			ExpectIPv6Blocked:  true,
			ExpectHTTPSBlocked: true,
			Timeout:            time.Second,
			NegCacheMaxLatency: 100 * time.Millisecond,
		}

		findByName := func(report SelfTestReport, name string) (CheckResult, bool) {
			for _, c := range report.Checks {
				if c.Name == name {
					return c, true
				}
			}
			return CheckResult{}, false
		}

		passReport := RunSelfTest(context.Background(), baseOpts)
		if !passReport.Passed {
			t.Fatalf("expected DNSSEC self-test to pass when both target and unbound return SERVFAIL:\n%s", passReport.FormatText())
		}
		if !frontendSawBad.Load() || !unboundSawBad.Load() {
			t.Fatalf("expected both target (%v) and unbound (%v) to receive dnssec-failed.org probe", frontendSawBad.Load(), unboundSawBad.Load())
		}
		e2eCheck, ok := findByName(passReport, "dnssec_validation")
		if !ok || !e2eCheck.Passed || !strings.Contains(e2eCheck.Detail, "addr="+frontendSrv.addr) {
			t.Fatalf("expected passing dnssec_validation against target %s, got ok=%v check=%+v", frontendSrv.addr, ok, e2eCheck)
		}
		ubCheck, ok := findByName(passReport, "unbound_dnssec")
		if !ok || !ubCheck.Passed || !strings.Contains(ubCheck.Detail, "addr="+unboundSrv.addr) {
			t.Fatalf("expected passing unbound_dnssec against unbound %s, got ok=%v check=%+v", unboundSrv.addr, ok, ubCheck)
		}

		frontendLeakNoError.Store(true)
		defer frontendLeakNoError.Store(false)
		leakReport := RunSelfTest(context.Background(), baseOpts)
		if leakReport.Passed {
			t.Fatalf("expected overall FAIL when target leaks NOERROR on bad DNSSEC domain:\n%s", leakReport.FormatText())
		}
		e2eLeak, ok := findByName(leakReport, "dnssec_validation")
		if !ok || e2eLeak.Passed {
			t.Fatalf("expected dnssec_validation FAIL on target NOERROR leak, got ok=%v check=%+v", ok, e2eLeak)
		}
		ubLeak, ok := findByName(leakReport, "unbound_dnssec")
		if !ok || !ubLeak.Passed {
			t.Fatalf("expected unbound_dnssec PASS while target leaked, got ok=%v check=%+v", ok, ubLeak)
		}

		frontendLeakNoError.Store(false)
		_, frontendPort, splitErr := net.SplitHostPort(frontendSrv.addr)
		if splitErr != nil {
			t.Fatalf("split frontend addr %q: %v", frontendSrv.addr, splitErr)
		}
		for _, tc := range []struct {
			name        string
			unboundAddr string
		}{
			{name: "empty_unbound", unboundAddr: ""},
			{name: "same_as_target", unboundAddr: frontendSrv.addr},
			{name: "same_endpoint_mapped_v6", unboundAddr: net.JoinHostPort("::ffff:127.0.0.1", frontendPort)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				opts := baseOpts
				opts.UnboundAddr = tc.unboundAddr
				rep := RunSelfTest(context.Background(), opts)
				if !rep.Passed {
					t.Fatalf("expected PASS for %s:\n%s", tc.name, rep.FormatText())
				}
				if c, found := findByName(rep, "dnssec_validation"); !found || !c.Passed {
					t.Fatalf("expected passing dnssec_validation for %s, got found=%v check=%+v", tc.name, found, c)
				}
				if c, found := findByName(rep, "unbound_dnssec"); found {
					t.Fatalf("expected no duplicate unbound_dnssec for %s, got %+v", tc.name, c)
				}
			})
		}

		t.Run("error_path_includes_addr", func(t *testing.T) {
			silentSrv := startMockDNSServer(t, false, func(req []byte) []byte { return nil })
			res := checkDNSSECValidation(context.Background(), "unbound_dnssec", silentSrv.addr, "dnssec-failed.org", 20*time.Millisecond)
			if res.Passed || res.Name != "unbound_dnssec" || !strings.Contains(res.Detail, "addr="+silentSrv.addr) {
				t.Fatalf("expected failed check with addr=%s in detail, got %+v", silentSrv.addr, res)
			}
		})
	})

	t.Run("exchange_udp_rejects_mismatched_question", func(t *testing.T) {
		srv := startMockDNSServer(t, false, func(req []byte) []byte {
			wrongQuery, err := EncodeQuery(binary.BigEndian.Uint16(req[0:2]), "other.example", TypeA)
			if err != nil {
				return nil
			}
			return buildMockResponse(wrongQuery, RcodeNoError, []mockRR{{qtype: TypeA, ttl: 60, rdata: []byte{192, 0, 2, 9}}})
		})

		_, err := ExchangeUDP(context.Background(), srv.addr, "expected.example", TypeA)
		if !errors.Is(err, ErrInvalidPacket) {
			t.Fatalf("expected ErrInvalidPacket on question mismatch, got: %v", err)
		}
	})

	t.Run("exchange_udp_rejects_noerror_without_question_section", func(t *testing.T) {
		srv := startMockDNSServer(t, false, func(req []byte) []byte {
			resp := make([]byte, 12)
			copy(resp[:2], req[:2])
			resp[2] = 0x81
			resp[3] = 0x80
			return resp
		})

		_, err := ExchangeUDP(context.Background(), srv.addr, "expected.example", TypeA)
		if !errors.Is(err, ErrInvalidPacket) {
			t.Fatalf("expected ErrInvalidPacket on qdcount=0 NOERROR reply, got: %v", err)
		}
	})
}

func TestSelfTestReportFormatJSON(t *testing.T) {
	t.Run("passing_report", func(t *testing.T) {
		report := SelfTestReport{
			Passed: true,
			Checks: []CheckResult{
				{Name: "unbound_alive", Passed: true, Latency: 1250 * time.Microsecond, Detail: "addr=127.0.0.1:5301 rcode=NOERROR"},
				{Name: "cn_resolution", Passed: true, Latency: 3500 * time.Microsecond, Detail: "qname=www.baidu.com rcode=NOERROR"},
			},
		}
		raw, err := report.FormatJSON()
		if err != nil {
			t.Fatalf("FormatJSON: %v", err)
		}

		var envelope struct {
			Passed      bool          `json:"passed"`
			PassedCount int           `json:"passed_count"`
			TotalCount  int           `json:"total_count"`
			Checks      []CheckResult `json:"checks"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			t.Fatalf("unmarshal envelope: %v\n%s", err, raw)
		}
		if !envelope.Passed || envelope.PassedCount != 2 || envelope.TotalCount != 2 {
			t.Fatalf("unexpected counts/passed: %+v\n%s", envelope, raw)
		}
		if len(envelope.Checks) != 2 || envelope.Checks[0].Latency != 1250*time.Microsecond || envelope.Checks[1].Name != "cn_resolution" {
			t.Fatalf("unexpected checks: %+v", envelope.Checks)
		}

		var roundTrip SelfTestReport
		if err := json.Unmarshal(raw, &roundTrip); err != nil {
			t.Fatalf("unmarshal SelfTestReport: %v", err)
		}
		if roundTrip.Passed != report.Passed || !slices.Equal(roundTrip.Checks, report.Checks) {
			t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", roundTrip, report)
		}
	})

	t.Run("failing_report", func(t *testing.T) {
		report := SelfTestReport{
			Passed: false,
			Checks: []CheckResult{
				{Name: "unbound_alive", Passed: true, Latency: 500 * time.Microsecond, Detail: "ok"},
				{Name: "dnssec_validation", Passed: false, Latency: 2 * time.Millisecond, Detail: "addr=127.0.0.1:53 rcode=NOERROR (expected SERVFAIL)"},
			},
		}
		raw, err := report.FormatJSON()
		if err != nil {
			t.Fatalf("FormatJSON: %v", err)
		}

		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("unmarshal map: %v\n%s", err, raw)
		}
		if payload["passed"] != false || payload["passed_count"] != float64(1) || payload["total_count"] != float64(2) {
			t.Fatalf("unexpected payload: %+v", payload)
		}
		checks, ok := payload["checks"].([]any)
		if !ok || len(checks) != 2 {
			t.Fatalf("unexpected checks array: %+v", payload["checks"])
		}
		second, ok := checks[1].(map[string]any)
		if !ok || second["name"] != "dnssec_validation" || second["passed"] != false || second["latency_ns"] != float64(2*time.Millisecond) {
			t.Fatalf("unexpected failing check entry: %+v", checks[1])
		}

		var roundTrip SelfTestReport
		if err := json.Unmarshal(raw, &roundTrip); err != nil {
			t.Fatalf("unmarshal SelfTestReport: %v", err)
		}
		if roundTrip.Passed || !slices.Equal(roundTrip.Checks, report.Checks) {
			t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", roundTrip, report)
		}
	})

	t.Run("empty_and_nil_checks_serialize_as_empty_array", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			checks []CheckResult
		}{
			{name: "nil", checks: nil},
			{name: "empty", checks: []CheckResult{}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				raw, err := (SelfTestReport{Passed: false, Checks: tc.checks}).FormatJSON()
				if err != nil {
					t.Fatalf("FormatJSON: %v", err)
				}
				if !strings.Contains(string(raw), `"checks": []`) {
					t.Fatalf("expected non-null empty checks array, got:\n%s", raw)
				}
				var payload map[string]any
				if err := json.Unmarshal(raw, &payload); err != nil {
					t.Fatalf("unmarshal: %v", err)
				}
				if payload["passed_count"] != float64(0) || payload["total_count"] != float64(0) {
					t.Fatalf("expected 0/0 counts, got %+v", payload)
				}
				arr, ok := payload["checks"].([]any)
				if !ok || len(arr) != 0 {
					t.Fatalf("expected empty JSON array for checks, got %#v", payload["checks"])
				}
			})
		}
	})
}

func TestSameEndpoint(t *testing.T) {
	cases := []struct {
		name string
		a, b string
		want bool
	}{
		{name: "identical_ipv4", a: "127.0.0.1:5301", b: "127.0.0.1:5301", want: true},
		{name: "ipv4_mapped_ipv6", a: "[::ffff:127.0.0.1]:5301", b: "127.0.0.1:5301", want: true},
		{name: "non_canonical_ipv6", a: "[0:0::1]:5301", b: "[::1]:5301", want: true},
		{name: "uppercase_ipv6", a: "[2001:DB8::1]:53", b: "[2001:db8::1]:53", want: true},
		{name: "hostname_case_and_dot", a: "LOCALHOST.:5301", b: "localhost:5301", want: true},
		{name: "different_ports", a: "127.0.0.1:53", b: "127.0.0.1:5301", want: false},
		{name: "different_hosts", a: "127.0.0.1:5301", b: "[::1]:5301", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sameEndpoint(tc.a, tc.b); got != tc.want {
				t.Fatalf("sameEndpoint(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func withAuthoritySOA(mname, rname string, ttl uint32) func([]byte) []byte {
	return func(resp []byte) []byte {
		mWire, err := encodeQName(mname)
		if err != nil {
			panic(err)
		}
		rWire, err := encodeQName(rname)
		if err != nil {
			panic(err)
		}
		rdata := make([]byte, 0, len(mWire)+len(rWire)+20)
		rdata = append(rdata, mWire...)
		rdata = append(rdata, rWire...)
		rdata = binary.BigEndian.AppendUint32(rdata, 1)
		rdata = binary.BigEndian.AppendUint32(rdata, 3600)
		rdata = binary.BigEndian.AppendUint32(rdata, 600)
		rdata = binary.BigEndian.AppendUint32(rdata, 86400)
		rdata = binary.BigEndian.AppendUint32(rdata, ttl)

		nsCount := binary.BigEndian.Uint16(resp[8:10])
		binary.BigEndian.PutUint16(resp[8:10], nsCount+1)
		resp = append(resp, 0xc0, 0x0c)
		resp = binary.BigEndian.AppendUint16(resp, uint16(TypeSOA))
		resp = binary.BigEndian.AppendUint16(resp, classIN)
		resp = binary.BigEndian.AppendUint32(resp, ttl)
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
		resp = append(resp, rdata...)
		return resp
	}
}

func TestSelfTestHardeningRegressions(t *testing.T) {
	t.Run("quick_mode_rejects_nxdomain_and_empty_noerror", func(t *testing.T) {
		loopbackIP := netip.MustParseAddr("127.0.0.1").As4()
		for _, tc := range []struct {
			name    string
			rcode   Rcode
			answers []mockRR
			wantOK  bool
		}{
			{name: "nxdomain_fails", rcode: RcodeNXDomain, answers: nil, wantOK: false},
			{name: "empty_noerror_fails", rcode: RcodeNoError, answers: nil, wantOK: false},
			{name: "answered_noerror_passes", rcode: RcodeNoError, answers: []mockRR{{nameCompressed: true, qtype: TypeA, ttl: 60, rdata: loopbackIP[:]}}, wantOK: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := startMockDNSServer(t, false, func(req []byte) []byte {
					return buildMockResponse(req, tc.rcode, tc.answers)
				})
				rep := RunSelfTest(context.Background(), SelfTestOptions{
					TargetAddr: srv.addr,
					Quick:      true,
					CNDomain:   "localhost.",
					Timeout:    2 * time.Second,
				})
				if rep.Passed != tc.wantOK {
					t.Fatalf("Quick Passed=%v, want %v:\n%s", rep.Passed, tc.wantOK, rep.FormatText())
				}
			})
		}
	})

	t.Run("default_nx_probe_avoids_local_invalid_zone", func(t *testing.T) {
		cnIP := netip.MustParseAddr("220.181.38.148").As4()
		var (
			mu      sync.Mutex
			nxNames []string
		)
		srv := startMockDNSServer(t, true, func(req []byte) []byte {
			qname, qtype, _ := parseMockQuestion(req)
			if strings.HasPrefix(qname, "nx-probe-") {
				mu.Lock()
				nxNames = append(nxNames, qname)
				mu.Unlock()
				return buildMockResponse(req, RcodeNXDomain, nil)
			}
			if qtype == TypeA {
				return buildMockResponse(req, RcodeNoError, []mockRR{{nameCompressed: true, qtype: TypeA, ttl: 60, rdata: cnIP[:]}})
			}
			return buildMockResponse(req, RcodeNoError, nil)
		})
		rep := RunSelfTest(context.Background(), SelfTestOptions{
			TargetAddr: srv.addr,
			CNDomain:   "www.baidu.com",
			Timeout:    2 * time.Second,
		})
		if !rep.Passed {
			t.Fatalf("expected PASS:\n%s", rep.FormatText())
		}
		mu.Lock()
		defer mu.Unlock()
		if len(nxNames) < 2 {
			t.Fatalf("expected 2 nx-probe queries, got %v", nxNames)
		}
		for _, n := range nxNames {
			if strings.HasSuffix(n, ".invalid") {
				t.Fatalf("default nx-probe domain %q must not use local .invalid zone", n)
			}
			if !strings.HasSuffix(n, ".example.com") {
				t.Fatalf("default nx-probe domain %q expected .example.com suffix", n)
			}
		}
	})

	t.Run("blocked_qtype_distinguishes_synthetic_soa_from_upstream_nodata", func(t *testing.T) {
		cnIP := netip.MustParseAddr("220.181.38.148").As4()
		for _, tc := range []struct {
			name            string
			authSOA         string
			expectSOA       string
			expectNoAuth    bool
			wantPolicyPass  bool
			wantDetailMatch string
		}{
			{
				name:            "synthetic_soa_matches",
				authSOA:         "ns.sodadns.invalid.",
				expectSOA:       DefaultSyntheticBlockedSOAMName,
				wantPolicyPass:  true,
				wantDetailMatch: "soa=ns.sodadns.invalid",
			},
			{
				name:            "upstream_soa_rejected",
				authSOA:         "dns.baidu.com.",
				expectSOA:       DefaultSyntheticBlockedSOAMName,
				wantPolicyPass:  false,
				wantDetailMatch: "expected synthetic SOA ns.sodadns.invalid",
			},
			{
				name:            "missing_soa_rejected_when_expected",
				authSOA:         "",
				expectSOA:       DefaultSyntheticBlockedSOAMName,
				wantPolicyPass:  false,
				wantDetailMatch: "expected synthetic SOA ns.sodadns.invalid",
			},
			{
				name:            "neg_cache_zero_rejects_upstream_soa",
				authSOA:         "dns.baidu.com.",
				expectNoAuth:    true,
				wantPolicyPass:  false,
				wantDetailMatch: "expected 0 authority records",
			},
			{
				name:            "neg_cache_zero_accepts_empty_no_authority",
				authSOA:         "",
				expectNoAuth:    true,
				wantPolicyPass:  true,
				wantDetailMatch: "authorities=0",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := startMockDNSServer(t, true, func(req []byte) []byte {
					qname, qtype, _ := parseMockQuestion(req)
					switch {
					case strings.HasPrefix(qname, "nx-"):
						return buildMockResponse(req, RcodeNXDomain, nil)
					case qtype == TypeAAAA || qtype == TypeHTTPS:
						if tc.authSOA != "" {
							return buildMockResponse(req, RcodeNoError, nil, withAuthoritySOA(tc.authSOA, "hostmaster.example.", 300))
						}
						return buildMockResponse(req, RcodeNoError, nil)
					default:
						return buildMockResponse(req, RcodeNoError, []mockRR{{nameCompressed: true, qtype: TypeA, ttl: 60, rdata: cnIP[:]}})
					}
				})
				rep := RunSelfTest(context.Background(), SelfTestOptions{
					TargetAddr:               srv.addr,
					CNDomain:                 "www.baidu.com",
					NXDomain:                 "nx-test.example.com",
					ExpectIPv6Blocked:        true,
					ExpectHTTPSBlocked:       true,
					ExpectBlockedSOAMName:    tc.expectSOA,
					ExpectBlockedNoAuthority: tc.expectNoAuth,
					Timeout:                  2 * time.Second,
				})
				if rep.Passed != tc.wantPolicyPass {
					t.Fatalf("Passed=%v, want %v:\n%s", rep.Passed, tc.wantPolicyPass, rep.FormatText())
				}
				for _, cname := range []string{"ipv6_policy", "https_qtype_policy"} {
					var found bool
					for _, c := range rep.Checks {
						if c.Name == cname {
							found = true
							if c.Passed != tc.wantPolicyPass {
								t.Errorf("%s Passed=%v, want %v (%s)", cname, c.Passed, tc.wantPolicyPass, c.Detail)
							}
							if !strings.Contains(c.Detail, tc.wantDetailMatch) {
								t.Errorf("%s Detail=%q, want substring %q", cname, c.Detail, tc.wantDetailMatch)
							}
						}
					}
					if !found {
						t.Fatalf("missing check %s", cname)
					}
				}
			})
		}
	})
}
