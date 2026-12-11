package main

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"time"
)

type trainSpec struct {
	Up                bool
	Count, Size, Rate int
	Token             uint32
}
type trainCounts struct {
	Received  int     `json:"received"`
	Duplicate int     `json:"duplicate"`
	Reorder   int     `json:"reorder"`
	Invalid   int     `json:"invalid"`
	JitterP95 float64 `json:"gap_variation_p95_us"`
	WindowMS  float64 `json:"receive_window_ms"`
}

func validSpec(s trainSpec) bool {
	return s.Size >= 32 && s.Size <= 1400 && s.Count > 0 && s.Count <= 65536 && s.Rate >= 1000 && s.Rate <= 50000
}
func trainSend(u *net.UDPConn, remote *net.UDPAddr, s trainSpec) (float64, error) {
	b := make([]byte, s.Size)
	binary.BigEndian.PutUint32(b, s.Token)
	for i := 16; i < s.Size; i++ {
		b[i] = byte(i * 37)
	}
	begin := time.Now()
	off := time.Duration(0)
	batch := s.Rate / 1000
	for i := 0; i < s.Count; i++ {
		binary.BigEndian.PutUint32(b[4:], uint32(i))
		binary.BigEndian.PutUint64(b[8:], uint64(time.Since(begin).Nanoseconds()))
		var e error
		if remote == nil {
			_, e = u.Write(b)
		} else {
			_, e = u.WriteToUDP(b, remote)
		}
		if e != nil {
			return 0, e
		}
		if (i+1)%batch == 0 && i+1 < s.Count {
			until := begin.Add(time.Duration((i+1)/batch)*time.Millisecond + off)
			if lag := time.Since(until); lag > 3*time.Millisecond {
				off += lag
				until = until.Add(lag)
			}
			time.Sleep(time.Until(until))
		}
	}
	return float64(time.Since(begin).Nanoseconds()) / 1e6, nil
}
func trainReceive(u *net.UDPConn, remote *net.UDPAddr, s trainSpec) trainCounts {
	var c trainCounts
	seen := make([]bool, s.Count)
	packet := make([]byte, s.Size+32)
	hi := -1
	var first, prev time.Time
	var previousStamp int64
	var gaps []int64
	for c.Received < s.Count {
		n, a, e := u.ReadFromUDP(packet)
		if e != nil {
			break
		}
		now := time.Now()
		if n != s.Size || a.Port != remote.Port || !a.IP.Equal(remote.IP) || binary.BigEndian.Uint32(packet) != s.Token || packet[n-1] != byte((s.Size-1)*37) {
			c.Invalid++
			continue
		}
		i := int(binary.BigEndian.Uint32(packet[4:]))
		if i >= s.Count {
			c.Invalid++
			continue
		}
		if seen[i] {
			c.Duplicate++
			continue
		}
		seen[i] = true
		stamp := int64(binary.BigEndian.Uint64(packet[8:]))
		if hi >= 0 && i == hi+1 && !prev.IsZero() {
			d := now.Sub(prev).Nanoseconds() - (stamp - previousStamp)
			if d < 0 {
				d = -d
			}
			gaps = append(gaps, d)
		}
		if i < hi {
			c.Reorder++
		} else {
			hi = i
			prev = now
			previousStamp = stamp
		}
		if c.Received == 0 {
			first = now
		}
		c.Received++
		c.WindowMS = float64(now.Sub(first).Nanoseconds()) / 1e6
	}
	if len(gaps) > 0 {
		sort.Slice(gaps, func(i, j int) bool { return gaps[i] < gaps[j] })
		c.JitterP95 = samplePercentile(gaps, 95)
	}
	return c
}
func trainServer(c net.Conn) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	line, e := r.ReadBytes('\n')
	if e != nil {
		return
	}
	var s trainSpec
	if json.Unmarshal(line, &s) != nil || !validSpec(s) {
		return
	}
	ip := c.LocalAddr().(*net.TCPAddr).IP
	f := "udp6"
	if ip.To4() != nil {
		f = "udp4"
	}
	u, e := net.ListenUDP(f, &net.UDPAddr{IP: ip})
	if e != nil {
		return
	}
	defer u.Close()
	u.SetReadBuffer(2 << 20)
	u.SetWriteBuffer(1 << 20)
	u.SetDeadline(time.Now().Add(4 * time.Second))
	var a [3]byte
	a[0] = addrMarker(c.RemoteAddr().(*net.TCPAddr).IP)
	binary.BigEndian.PutUint16(a[1:], uint16(u.LocalAddr().(*net.UDPAddr).Port))
	if _, e = c.Write(a[:]); e != nil {
		return
	}
	var hello [5]byte
	n, remote, e := u.ReadFromUDP(hello[:])
	if e != nil || n != 5 || binary.BigEndian.Uint32(hello[:]) != s.Token {
		return
	}
	hello[4] = addrMarker(remote.IP)
	if _, e = u.WriteToUDP(hello[:], remote); e != nil {
		return
	}
	if _, e = r.ReadByte(); e != nil {
		return
	}
	if s.Up {
		ch := make(chan trainCounts, 1)
		go func() { ch <- trainReceive(u, remote, s) }()
		if _, e = r.ReadByte(); e != nil {
			u.SetReadDeadline(time.Now())
			<-ch
			return
		}
		u.SetReadDeadline(time.Now().Add(140 * time.Millisecond))
		json.NewEncoder(c).Encode(<-ch)
	} else {
		ms, e := trainSend(u, remote, s)
		if e != nil {
			return
		}
		json.NewEncoder(c).Encode(ms)
		r.ReadByte()
	}
}

type oneResult struct {
	Mode                 string `json:"mode"`
	Round                int    `json:"round"`
	Family               string `json:"family"`
	Dir                  string `json:"direction"`
	Size, Rate, Sent     int
	SendMS               float64 `json:"sender_ms"`
	CoreTicks, BusyTicks int64
	Failure              string `json:"failure,omitempty"`
	trainCounts
}

func oneRun(row *oneResult, pid, host string, ms int, mark byte) error {
	var token [4]byte
	if _, e := rand.Read(token[:]); e != nil {
		return e
	}
	s := trainSpec{Up: row.Dir == "up", Count: row.Rate * ms / 1000, Size: row.Size, Rate: row.Rate, Token: binary.BigEndian.Uint32(token[:])}
	c, e := net.DialTimeout("tcp"+row.Family, endpoint(host), time.Second)
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, e = c.Write([]byte{'Z'}); e != nil {
		return e
	}
	if e = json.NewEncoder(c).Encode(s); e != nil {
		return e
	}
	var ack [3]byte
	if _, e = io.ReadFull(c, ack[:]); e != nil {
		return e
	}
	if ack[0] != mark {
		return fmt.Errorf("control path")
	}
	dest := &net.UDPAddr{IP: net.ParseIP(host), Port: int(binary.BigEndian.Uint16(ack[1:]))}
	u, e := net.DialUDP("udp"+row.Family, nil, dest)
	if e != nil {
		return e
	}
	defer u.Close()
	u.SetReadBuffer(2 << 20)
	u.SetWriteBuffer(1 << 20)
	u.SetDeadline(time.Now().Add(700 * time.Millisecond))
	var hello [5]byte
	copy(hello[:], token[:])
	if _, e = u.Write(hello[:]); e != nil {
		return e
	}
	n, e := u.Read(hello[:])
	if e != nil {
		return e
	}
	if n != 5 || binary.BigEndian.Uint32(hello[:]) != s.Token || hello[4] != mark {
		return fmt.Errorf("UDP path handshake")
	}
	u.SetDeadline(time.Now().Add(4 * time.Second))
	a := counters(pid)
	if _, e = c.Write([]byte{1}); e != nil {
		return e
	}
	if s.Up {
		row.SendMS, e = trainSend(u, nil, s)
		if e != nil {
			return e
		}
		row.Sent = s.Count
		if _, e = c.Write([]byte{2}); e != nil {
			return e
		}
		if e = json.NewDecoder(c).Decode(&row.trainCounts); e != nil {
			return e
		}
	} else {
		ch := make(chan trainCounts, 1)
		go func() { ch <- trainReceive(u, dest, s) }()
		e = json.NewDecoder(c).Decode(&row.SendMS)
		u.SetReadDeadline(time.Now().Add(140 * time.Millisecond))
		row.trainCounts = <-ch
		if e != nil {
			return e
		}
		row.Sent = s.Count
		if _, e = c.Write([]byte{2}); e != nil {
			return e
		}
	}
	b := counters(pid)
	row.CoreTicks = b.Core - a.Core
	row.BusyTicks = b.BusyTicks - a.BusyTicks
	return nil
}
func directional() {
	mode := os.Args[2]
	round, _ := strconv.Atoi(os.Args[3])
	f, pid := os.Args[4], os.Args[5]
	ms, _ := strconv.Atoi(os.Args[6])
	host := miss4
	cn := match4
	if f == "6" {
		host = miss6
		cn = match6
	}
	mark := byte(relayMarker)
	if mode == "base" {
		mark = peerMarker
	}
	dirs := []string{"up", "down"}
	if round%2 == 0 {
		dirs[0], dirs[1] = dirs[1], dirs[0]
	}
	for _, d := range dirs {
		for _, load := range [][2]int{{64, 1000}, {1200, 10000}, {1200, 40000}} {
			row := oneResult{Mode: mode, Round: round, Family: f, Dir: d, Size: load[0], Rate: load[1]}
			if e := oneRun(&row, pid, host, ms, mark); e != nil {
				row.Failure = fmt.Sprintf("%T", e)
				if e.Error() == "UDP path handshake" || e.Error() == "control path" {
					row.Failure = e.Error()
				}
			}
			b, _ := json.Marshal(row)
			fmt.Println("ONE", string(b))
		}
	}
	for _, proto := range []string{"udp", "tcp"} {
		for _, kind := range []string{"A", "AAAA"} {
			hits := map[string]int{"core": 0, "peer": 0, "timeout": 0, "other": 0}
			for i := 0; i < 48; i++ {
				id := uint16(2000 + 2*i)
				if kind == "AAAA" {
					id++
				}
				e := dnsOp(cn, f, proto, id, "203.0.113.19")
				if e == nil {
					hits["core"]++
				} else if e == externalDNS {
					hits["peer"]++
				} else if ne, ok := e.(net.Error); ok && ne.Timeout() {
					hits["timeout"]++
				} else {
					hits["other"]++
				}
			}
			b, _ := json.Marshal(hits)
			fmt.Printf("DNS_SOURCE %s %d %s %s %s %s\n", mode, round, f, proto, kind, string(b))
		}
	}
}
