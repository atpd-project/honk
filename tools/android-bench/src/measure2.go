package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const port = "29462"
const match4 = "120.196.165.7"
const miss4 = "8.8.8.8"
const match6 = "2409:8057:2000::8"
const miss6 = "2001:4860:4860::8888"

var data = make([]byte, 64)
var reply [64]byte

func fatal(e error) {
	if e != nil {
		panic(e)
	}
}
func endpoint(host string) string { return net.JoinHostPort(host, port) }

func question(id uint16, t uint16) []byte {
	w := make([]byte, 12)
	binary.BigEndian.PutUint16(w, id)
	binary.BigEndian.PutUint16(w[2:], 0x0100)
	binary.BigEndian.PutUint16(w[4:], 1)
	for _, l := range strings.Split(queryName, ".") {
		w = append(w, byte(len(l)))
		w = append(w, l...)
	}
	return append(w, 0, byte(t>>8), byte(t), 0, 1)
}
func labelEnd(w []byte, pos int) (int, bool) {
	for pos < len(w) {
		n := int(w[pos])
		pos++
		if n == 0 {
			return pos, true
		}
		if n&192 == 192 {
			return pos + 1, pos < len(w)
		}
		if n > 63 || pos+n > len(w) {
			return 0, false
		}
		pos += n
	}
	return 0, false
}
func dnsReply(q []byte) ([]byte, bool) {
	if len(q) < 17 {
		return nil, false
	}
	p, ok := labelEnd(q, 12)
	if !ok || p+4 > len(q) {
		return nil, false
	}
	t := binary.BigEndian.Uint16(q[p:])
	id := binary.BigEndian.Uint16(q)
	exp := question(id, t)
	if string(exp[12:]) != string(q[12:p+4]) || (t != 1 && t != 28) {
		return nil, false
	}
	data := net.ParseIP("198.51.100.77").To4()
	if t == 28 {
		data = net.ParseIP("2001:db8:100::77").To16()
	}
	w := append([]byte(nil), q[:p+4]...)
	binary.BigEndian.PutUint16(w[2:], 0x8580)
	binary.BigEndian.PutUint16(w[6:], 1)
	binary.BigEndian.PutUint32(w[8:12], 0)
	w = append(w, 0xc0, 0x0c, byte(t>>8), byte(t), 0, 1, 0, 0, 0, 0, 0, byte(len(data)))
	return append(w, data...), true
}
func tcpRead(c net.Conn) ([]byte, error) {
	var h [2]byte
	if _, e := io.ReadFull(c, h[:]); e != nil {
		return nil, e
	}
	b := make([]byte, binary.BigEndian.Uint16(h[:]))
	_, e := io.ReadFull(c, b)
	return b, e
}
func tcpWrite(c net.Conn, b []byte) error {
	frame := make([]byte, len(b)+2)
	binary.BigEndian.PutUint16(frame, uint16(len(b)))
	copy(frame[2:], b)
	_, e := c.Write(frame)
	return e
}

const peerMarker = 1
const relayMarker = 5

var expectedMarker byte
var echoseq uint64
var otherPath = errors.New("unexpected verified echo path")
var externalDNS = errors.New("fixture DNS answered instead of the core")

func addrMarker(ip net.IP) byte {
	if ip[len(ip)-1] == 5 {
		return relayMarker
	}
	return peerMarker
}

const queryName = "probe.audit.test"
const deny4 = "203.0.113.77"
const deny6 = "2001:db8:dead::77"

func srcHost(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	fatal(err)
	return host
}
func runDNS(family, host string) {
	u, e := net.ListenPacket("udp"+family, net.JoinHostPort(host, "53"))
	fatal(e)
	l, e := net.Listen("tcp"+family, net.JoinHostPort(host, "53"))
	fatal(e)
	go func() {
		b := make([]byte, 1500)
		for {
			n, a, e := u.ReadFrom(b)
			if e != nil {
				return
			}
			if ans, ok := dnsReply(b[:n]); ok {
				if id := binary.BigEndian.Uint16(ans); id >= 40000 {
					fmt.Println("DNS_PEER udp", id)
				}
				_, _ = u.WriteTo(ans, a)
			}
		}
	}()
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				if q, e := tcpRead(c); e == nil {
					if r, ok := dnsReply(q); ok {
						if id := binary.BigEndian.Uint16(r); id >= 40000 {
							fmt.Println("DNS_PEER tcp", id)
						}
						_ = tcpWrite(c, r)
					}
				}
			}(c)
		}
	}()
}
func dnsOp(host, family, proto string, id uint16, expected string) error {
	c, e := net.DialTimeout(proto+family, net.JoinHostPort(host, "53"), time.Second)
	if e != nil {
		return e
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	recordType := uint16(1)
	answerBytes := 4
	if id%2 == 1 {
		recordType = 28
		answerBytes = 16
		if expected == "203.0.113.19" {
			expected = "2001:db8:100::19"
		} else {
			expected = "2001:db8:100::77"
		}
	}
	q := question(id, recordType)
	var r []byte
	if proto == "udp" {
		if _, e = c.Write(q); e == nil {
			b := make([]byte, 512)
			var n int
			n, e = c.Read(b)
			r = b[:n]
		}
	} else {
		if e = tcpWrite(c, q); e == nil {
			r, e = tcpRead(c)
		}
	}
	if e != nil {
		return e
	}
	if len(r) < 12 || binary.BigEndian.Uint16(r) != id || r[2]&0x80 == 0 || r[3]&15 != 0 || binary.BigEndian.Uint16(r[6:]) != 1 {
		return fmt.Errorf("DNS header or answer count")
	}
	i, ok := labelEnd(r, 12)
	if !ok || i+4 > len(r) || string(r[12:i+4]) != string(q[12:]) {
		return fmt.Errorf("DNS question")
	}
	i, ok = labelEnd(r, i+4)
	if !ok || i+10+answerBytes > len(r) || binary.BigEndian.Uint16(r[i:]) != recordType || int(binary.BigEndian.Uint16(r[i+8:])) != answerBytes {
		return fmt.Errorf("DNS record")
	}
	if net.IP(r[i+10:i+10+answerBytes]).String() != expected {
		if (expected == "203.0.113.19" && net.IP(r[i+10:i+10+answerBytes]).String() == "198.51.100.77") || (expected == "2001:db8:100::19" && net.IP(r[i+10:i+10+answerBytes]).String() == "2001:db8:100::77") {
			return externalDNS
		}
		return fmt.Errorf("unexpected DNS answer %v, wanted %s", net.IP(r[i+10:i+10+answerBytes]), expected)
	}
	return nil
}
func observed(host, family, proto string) (string, error) {
	c, e := net.DialTimeout(proto+family, endpoint(host), time.Second)
	if e != nil {
		return "", e
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, e = c.Write([]byte{'P'}); e != nil {
		return "", e
	}
	if proto == "tcp" {
		b, e := io.ReadAll(c)
		return string(b), e
	}
	b := make([]byte, 128)
	n, e := c.Read(b)
	return string(b[:n]), e
}
func witness(mode string) {
	for _, f := range []string{"4", "6"} {
		h, cn, deny, src, via := miss4, match4, deny4, "198.18.254.1", "198.18.254.5"
		if f == "6" {
			h, cn, deny, src, via = miss6, match6, deny6, "2001:db8:feed::1", "2001:db8:feed::5"
		}
		for _, protocol := range []string{"tcp", "udp"} {
			want := via
			if mode == "base" {
				want = src
			}
			got, e := observed(h, f, protocol)
			if e != nil || got != want {
				panic(fmt.Sprintf("witness relay %s %s got=%q want=%q e=%v", f, protocol, got, want, e))
			}
			want = src
			if mode == "tun_stack" || mode == "tproxy" || mode == "hybrid" {
				want = via
			}
			got, e = observed(cn, f, protocol)
			if e != nil || got != want {
				panic(fmt.Sprintf("witness CNIP %s %s got=%q want=%q e=%v", f, protocol, got, want, e))
			}
		}
		expectedMarker = 0
		e := echoTCP(deny, f, 300*time.Millisecond)
		if (e != nil) != (mode != "base") {
			panic("negative TCP route witness")
		}
	}
	fmt.Println("GATES_OK")
}
func readTicks(pid string) int64 {
	if pid == "" || pid == "0" {
		return 0
	}
	b, e := os.ReadFile("/proc/" + pid + "/stat")
	fatal(e)
	s := string(b)
	f := strings.Fields(s[strings.LastIndex(s, ")")+1:])
	u, e := strconv.ParseInt(f[11], 10, 64)
	fatal(e)
	v, e := strconv.ParseInt(f[12], 10, 64)
	fatal(e)
	return u + v
}
func systemActive() int64 {
	b, e := os.ReadFile("/proc/stat")
	fatal(e)
	line, _, _ := strings.Cut(string(b), "\n")
	f := strings.Fields(line)
	var v int64
	for _, i := range []int{1, 2, 3, 6, 7, 8} {
		n, e := strconv.ParseInt(f[i], 10, 64)
		fatal(e)
		v += n
	}
	return v
}

func serveOne(c net.Conn) {
	defer c.Close()
	var typ [1]byte
	if _, err := io.ReadFull(c, typ[:]); err != nil {
		return
	}
	if typ[0] == 'Z' {
		trainServer(c)
		return
	}
	if typ[0] == 'D' || typ[0] == 'U' {
		serveStream(c, typ[0])
		return
	}
	if typ[0] == 'P' {
		_, _ = c.Write([]byte(srcHost(c.RemoteAddr())))
		return
	}
	if typ[0] == 'B' {
		typ[0] = addrMarker(c.RemoteAddr().(*net.TCPAddr).IP)
		if _, err := c.Write(typ[:]); err != nil {
			return
		}
		n, err := io.Copy(io.Discard, c)
		if err != nil {
			return
		}
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		_, _ = c.Write(b[:])
		return
	}
	var b [64]byte
	if _, err := io.ReadFull(c, b[:]); err == nil {
		b[0] = addrMarker(c.RemoteAddr().(*net.TCPAddr).IP)
		_, _ = c.Write(b[:])
	}
}
func server(family, bind string) {
	listener, err := net.Listen("tcp"+family, endpoint(bind))
	fatal(err)
	hosts := []string{match4, miss4, deny4}
	if family == "6" {
		hosts = []string{match6, miss6, deny6}
	}
	for _, host := range hosts {
		udp, err := net.ListenPacket("udp"+family, endpoint(host))
		fatal(err)
		go func(sock net.PacketConn) {
			var b [1500]byte
			for {
				n, addr, err := sock.ReadFrom(b[:])
				if err != nil {
					return
				}
				if n == 1 && b[0] == 'P' {
					_, _ = sock.WriteTo([]byte(srcHost(addr)), addr)
				} else {
					if n > 0 {
						b[0] = addrMarker(addr.(*net.UDPAddr).IP)
					}
					_, _ = sock.WriteTo(b[:n], addr)
				}
			}
		}(udp)
	}
	runDNS(family, hosts[0])
	fmt.Println("READY")
	for {
		c, e := listener.Accept()
		fatal(e)
		go serveOne(c)
	}
}
func echoTCP(h, f string, timeout time.Duration) (err error) {
	c, err := net.DialTimeout("tcp"+f, endpoint(h), timeout)
	if err != nil {
		return err
	}
	defer c.Close()
	t := c.(*net.TCPConn)
	_ = t.SetLinger(0)
	_ = c.SetDeadline(time.Now().Add(timeout))
	var req [65]byte
	req[0] = 'E'
	echoseq++
	binary.BigEndian.PutUint64(req[2:10], echoseq)
	if _, err = c.Write(req[:]); err != nil {
		return err
	}
	_, err = io.ReadFull(c, reply[:])
	if err == nil && binary.BigEndian.Uint64(reply[1:9]) != echoseq {
		return fmt.Errorf("wrong TCP sequence")
	}
	if err == nil && expectedMarker != 0 && reply[0] != expectedMarker {
		return otherPath
	}
	return err
}
func echoConnected(c net.Conn) error {
	echoseq++
	binary.BigEndian.PutUint64(data[1:9], echoseq)
	if _, e := c.Write(data); e != nil {
		return e
	}
	n, e := c.Read(reply[:])
	if e == nil && n == len(data) && binary.BigEndian.Uint64(reply[1:9]) != echoseq {
		return fmt.Errorf("wrong UDP sequence")
	}
	if e == nil && n != len(data) {
		return fmt.Errorf("short UDP response: %d", n)
	}
	if e == nil && expectedMarker != 0 && reply[0] != expectedMarker {
		return otherPath
	}
	return e
}
func echoNewUDP(h, f string, timeout time.Duration) error {
	c, e := net.DialTimeout("udp"+f, endpoint(h), timeout)
	if e != nil {
		return e
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	return echoConnected(c)
}

type sample struct {
	Client    float64
	Core      int64
	Qseq      int64
	PeerTicks int64
	BusyTicks int64
}

func counters(pid string) sample {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	r := sample{Client: float64(ru.Utime.Nano()+ru.Stime.Nano()) / 1e6, Qseq: -1}
	r.Core = readTicks(pid)
	r.PeerTicks = readTicks(os.Getenv("BENCH_PEER"))
	r.BusyTicks = systemActive()
	return r
}

type result struct {
	P99        float64 `json:"p99_us,omitempty"`
	Duplicates int     `json:"duplicates,omitempty"`
	Reordered  int     `json:"reordered,omitempty"`
	OfferedMS  float64 `json:"send_ms,omitempty"`
	DeliveryMS float64 `json:"delivery_ms,omitempty"`

	OK         int     `json:"valid"`
	WrongPath  int     `json:"other_path"`
	PeerDNS    int     `json:"peer_dns"`
	TimedOut   int     `json:"timeout"`
	OtherError int     `json:"other_error"`
	Mode       string  `json:"mode"`
	Round      int     `json:"round"`
	Family     string  `json:"family"`
	Work       string  `json:"work"`
	Path       string  `json:"traffic"`
	N          int     `json:"n"`
	Millis     float64 `json:"wall_ms"`
	Median     float64 `json:"p50_us,omitempty"`
	P95        float64 `json:"p95_us,omitempty"`
	Bytes      int64   `json:"bytes,omitempty"`
	ClientMS   float64 `json:"client_ms"`
	CoreTicks  int64   `json:"core_ticks"`
	PeerTicks  int64   `json:"peer_ticks"`
	BusyTicks  int64   `json:"system_busy_ticks"`
}

func done(r result, t time.Time, a sample, pid string, lat []int64) {
	r.Millis = float64(time.Since(t).Nanoseconds()) / 1e6
	b := counters(pid)
	r.ClientMS = b.Client - a.Client
	r.CoreTicks = b.Core - a.Core
	r.PeerTicks = b.PeerTicks - a.PeerTicks
	r.BusyTicks = b.BusyTicks - a.BusyTicks
	if len(lat) > 0 {
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		r.P99 = samplePercentile(lat, 99)
		r.Median = float64(lat[(len(lat)-1)/2]) / 1e3
		r.P95 = float64(lat[(len(lat)*95+99)/100-1]) / 1e3
	}
	enc := json.NewEncoder(os.Stdout)
	fatal(enc.Encode(r))
}
func bulk(r result, h, f, pid string, duration time.Duration) {
	c, e := net.DialTimeout("tcp"+f, endpoint(h), time.Second)
	fatal(e)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(duration + 4*time.Second))
	_, e = c.Write([]byte{'B'})
	fatal(e)
	var one [1]byte
	_, e = io.ReadFull(c, one[:])
	fatal(e)
	if expectedMarker != 0 && one[0] != expectedMarker {
		panic("bulk on wrong path")
	}
	payload := make([]byte, 128*1024)
	for i := 0; i < len(payload); i += 4096 {
		payload[i] = 0x71
	}
	a := counters(pid)
	t := time.Now()
	for time.Since(t) < duration {
		n, e := c.Write(payload)
		fatal(e)
		r.Bytes += int64(n)
		r.N++
	}
	fatal(c.(*net.TCPConn).CloseWrite())
	var count [8]byte
	_, e = io.ReadFull(c, count[:])
	fatal(e)
	if binary.BigEndian.Uint64(count[:]) != uint64(r.Bytes) {
		panic("bulk byte count mismatch")
	}
	done(r, t, a, pid, nil)
}
func bench(mode string, round int, f, pid string, n int, bulkMS int) {
	host := match4
	if f == "6" {
		host = match6
	}
	works := []string{"tcp_new", "udp_new", "udp_connected", "udp_sendto", "tcp_bulk"}
	path := os.Args[8]
	if path == "relay" {
		host = miss4
		if f == "6" {
			host = miss6
		}
	} else if path == "dns" {
		works = []string{"dns_udp_new", "dns_tcp_new"}
	} else if path != "bypass" {
		panic("unexpected path")
	}
	expectedMarker = peerMarker
	if mode != "base" && (path == "relay" || ((mode == "tun_stack" || mode == "tproxy" || mode == "hybrid") && path == "bypass")) {
		expectedMarker = relayMarker
	}
	offset := 100
	if mode != "base" {
		offset = 40000 + round*700
	}
	expected := "203.0.113.19"
	if mode == "base" || mode == "tun_auto" {
		expected = "198.51.100.77"
	}
	// Rotate the workload within each round to avoid a fixed thermal sequence.
	off := round % len(works)
	works = append(append([]string{}, works[off:]...), works[:off]...)
	for _, work := range works {
		r := result{Mode: mode, Round: round, Family: f, Work: work, Path: path}
		if work == "tcp_bulk" {
			bulk(r, host, f, pid, time.Duration(bulkMS)*time.Millisecond)
			continue
		}
		var connected net.Conn
		var packet *net.UDPConn
		var addr *net.UDPAddr
		var err error
		if work == "udp_connected" {
			connected, err = net.Dial("udp"+f, endpoint(host))
			fatal(err)
			_ = connected.SetDeadline(time.Now().Add(12 * time.Second))
		}
		if work == "udp_sendto" {
			packet, err = net.ListenUDP("udp"+f, nil)
			fatal(err)
			addr, err = net.ResolveUDPAddr("udp"+f, endpoint(host))
			fatal(err)
			_ = packet.SetDeadline(time.Now().Add(12 * time.Second))
		}
		latency := make([]int64, 0, n)
		runtime.GC()
		a := counters(pid)
		all := time.Now()
		for i := 0; i < n; i++ {
			t := time.Now()
			switch work {
			case "dns_tcp_new":
				err = dnsOp(host, f, "tcp", uint16(i+offset), expected)
			case "dns_udp_new":
				err = dnsOp(host, f, "udp", uint16(i+offset), expected)
			case "tcp_new":
				err = echoTCP(host, f, time.Second)
			case "udp_new":
				err = echoNewUDP(host, f, 150*time.Millisecond)
			case "udp_connected":
				connected.SetDeadline(time.Now().Add(120 * time.Millisecond))
				err = echoConnected(connected)
			case "udp_sendto":
				packet.SetDeadline(time.Now().Add(120 * time.Millisecond))
				echoseq++
				binary.BigEndian.PutUint64(data[1:9], echoseq)
				_, err = packet.WriteToUDP(data, addr)
				if err == nil {
					var size int
					size, _, err = packet.ReadFromUDP(reply[:])
					if err == nil && size == len(data) && binary.BigEndian.Uint64(reply[1:9]) != echoseq {
						err = fmt.Errorf("wrong UDP sendto sequence")
					}
					if err == nil && size != len(data) {
						err = fmt.Errorf("short UDP: %d", size)
					}
				}
			}
			if err == nil && work == "udp_sendto" && reply[0] != expectedMarker {
				err = otherPath
			}
			if err != nil {
				if err == externalDNS {
					r.PeerDNS++
				} else if err == otherPath {
					r.WrongPath++
				} else if e, ok := err.(net.Error); ok && e.Timeout() {
					r.TimedOut++
				} else {
					r.OtherError++
					if r.OtherError == 1 {
						fmt.Fprintln(os.Stderr, "SAMPLE_ERROR", mode, f, path, work, err)
					}
				}
				continue
			}
			latency = append(latency, time.Since(t).Nanoseconds())
		}
		r.N = n
		r.OK = len(latency)
		done(r, all, a, pid, latency)
		if connected != nil {
			_ = connected.Close()
		}
		if packet != nil {
			_ = packet.Close()
		}
	}
}
func main() {
	runtime.GOMAXPROCS(1)
	switch os.Args[1] {
	case "directional":
		directional()
	case "extended":
		selectBench()
	case "serve":
		server(os.Args[2], os.Args[3])
	case "gates":
		witness(os.Args[2])
	case "bench":
		round, e := strconv.Atoi(os.Args[3])
		fatal(e)
		n, e := strconv.Atoi(os.Args[6])
		fatal(e)
		ms, e := strconv.Atoi(os.Args[7])
		fatal(e)
		bench(os.Args[2], round, os.Args[4], os.Args[5], n, ms)
	}
}
