package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"

	"strconv"
	"time"
)

func samplePercentile(values []int64, p int) float64 {
	if len(values) == 0 {
		return 0
	}
	return float64(values[(len(values)*p+99)/100-1]) / 1000
}

// Each prepared connection exchanges the peer-observed path before the clock starts.
func serveStream(c net.Conn, op byte) {
	c.SetDeadline(time.Now().Add(15 * time.Second))
	var spec [8]byte
	if _, err := io.ReadFull(c, spec[:]); err != nil {
		return
	}
	size := int64(binary.BigEndian.Uint64(spec[:]))
	if size <= 0 || size > 512<<20 {
		return
	}
	marker := addrMarker(c.RemoteAddr().(*net.TCPAddr).IP)
	if _, err := c.Write([]byte{marker}); err != nil {
		return
	}
	var start [1]byte
	if _, err := io.ReadFull(c, start[:]); err != nil {
		return
	}
	var done int64
	var err error
	if op == 'U' {
		done, err = io.CopyN(io.Discard, c, size)
	} else {
		done, err = sendBlocks(c, size)
	}
	if err == nil {
		binary.BigEndian.PutUint64(spec[:], uint64(done))
		c.Write(spec[:])
	}
}

var block = make([]byte, 128*1024)

func sendBlocks(c net.Conn, n int64) (int64, error) {
	var wrote int64
	for wrote < n {
		k, err := c.Write(block[:min(int64(len(block)), n-wrote)])
		wrote += int64(k)
		if err != nil {
			return wrote, err
		}
	}
	return wrote, nil
}
func streams(r result, h, f, pid string, dir byte, count int, bytes int64) {
	var conns []*net.TCPConn
	n := bytes / int64(count)
	for k := 0; k < count; k++ {
		c, e := net.DialTimeout("tcp"+f, endpoint(h), time.Second)
		fatal(e)
		tcp := c.(*net.TCPConn)
		defer tcp.Close()
		tcp.SetDeadline(time.Now().Add(15 * time.Second))
		var init [9]byte
		init[0] = dir
		binary.BigEndian.PutUint64(init[1:], uint64(n))
		_, e = tcp.Write(init[:])
		fatal(e)
		var m [1]byte
		_, e = io.ReadFull(tcp, m[:])
		fatal(e)
		if m[0] != expectedMarker {
			panic("TCP transfer used unexpected path")
		}
		conns = append(conns, tcp)
	}
	a := counters(pid)
	t := time.Now()
	finish := make(chan error, count)
	for _, c := range conns {
		go func(c net.Conn) {
			_, e := c.Write([]byte{1})
			if e == nil {
				if dir == 'U' {
					_, e = sendBlocks(c, n)
				} else {
					_, e = io.CopyN(io.Discard, c, n)
				}
			}
			var tally [8]byte
			if e == nil {
				_, e = io.ReadFull(c, tally[:])
			}
			if e == nil && binary.BigEndian.Uint64(tally[:]) != uint64(n) {
				e = fmt.Errorf("TCP count mismatch")
			}
			finish <- e
		}(c)
	}
	for range conns {
		fatal(<-finish)
	}
	r.N = count
	r.OK = count
	r.Bytes = n * int64(count)
	done(r, t, a, pid, nil)
}

type udpStats struct {
	valid, wrong, invalid, duplicate, reorder int
	latency                                   []int64
	last                                      time.Time
}

func datagrams(r result, h, f, pid string, size, rate, msec int) {
	addr, e := net.ResolveUDPAddr("udp"+f, endpoint(h))
	fatal(e)
	conn, e := net.DialUDP("udp"+f, nil, addr)
	fatal(e)
	defer conn.Close()
	conn.SetReadBuffer(2 << 20)
	conn.SetWriteBuffer(1 << 20)
	limit := rate * msec / 1000
	token := uint32(time.Now().UnixNano())
	data := make([]byte, size)
	for i := 17; i < size; i++ {
		data[i] = byte(i * 31)
	}
	binary.BigEndian.PutUint32(data[1:5], token)
	// Warm the mapping and separate its setup cost from steady-state delivery.
	for i := 0; i < 3; i++ {
		conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
		conn.Write(data)
		w := make([]byte, size+1)
		n, e := conn.Read(w)
		if e == nil && n == size && w[0] == expectedMarker {
			break
		}
	}
	conn.SetDeadline(time.Time{})
	resultCh := make(chan udpStats, 1)
	start := time.Now()
	go func() {
		s := udpStats{}
		seen := make([]bool, limit)
		buf := make([]byte, size+16)
		highest := -1
		for {
			n, err := conn.Read(buf)
			if err != nil {
				break
			}
			now := time.Now()
			if n != size || binary.BigEndian.Uint32(buf[1:5]) != token {
				s.invalid++
				continue
			}
			id := int(binary.BigEndian.Uint32(buf[5:9]))
			stamp := int64(binary.BigEndian.Uint64(buf[9:17]))
			if stamp == 0 {
				continue
			}
			if id >= limit || buf[size-1] != byte((size-1)*31) {
				s.invalid++
				continue
			}
			if buf[0] != expectedMarker {
				s.wrong++
				continue
			}
			if seen[id] {
				s.duplicate++
				continue
			}
			seen[id] = true
			if id < highest {
				s.reorder++
			} else {
				highest = id
			}
			s.valid++
			s.last = now
			s.latency = append(s.latency, now.Sub(start).Nanoseconds()-stamp)
			if s.valid == limit {
				break
			}
		}
		resultCh <- s
	}()
	a := counters(pid)
	t := time.Now()
	batch := max(1, rate/1000)
	var tPaceOffset time.Duration
	for seq := 0; seq < limit; {
		slot := t.Add(time.Duration(seq/batch+1) * time.Millisecond)
		for j := 0; j < batch && seq < limit; j++ {
			binary.BigEndian.PutUint32(data[5:9], uint32(seq))
			binary.BigEndian.PutUint64(data[9:17], uint64(time.Since(start).Nanoseconds()))
			_, e = conn.Write(data)
			fatal(e)
			seq++
		}
		if seq < limit {
			if lag := time.Since(slot.Add(tPaceOffset)); lag > 3*time.Millisecond {
				tPaceOffset += lag
			}
			time.Sleep(time.Until(slot.Add(tPaceOffset)))
		}
	}
	end := time.Now()
	conn.SetReadDeadline(end.Add(120 * time.Millisecond))
	s := <-resultCh
	r.N = limit
	r.OK = s.valid
	r.WrongPath = s.wrong
	r.OtherError = s.invalid
	r.Duplicates = s.duplicate
	r.Reordered = s.reorder
	r.Bytes = int64(s.valid * size)
	r.OfferedMS = float64(end.Sub(t).Nanoseconds()) / 1e6
	if s.last.After(end) {
		end = s.last
	}
	r.DeliveryMS = float64(end.Sub(t).Nanoseconds()) / 1e6
	done(r, t, a, pid, s.latency)
}

func extended(mode string, round int, f, pid string, ms int) {
	h := miss4
	if f == "6" {
		h = miss6
	}
	expectedMarker = relayMarker
	if mode == "base" {
		expectedMarker = peerMarker
	}
	r := result{Mode: mode, Round: round, Family: f, Path: "relay"}
	bytes := int64(256 << 20)
	if ms < 200 {
		bytes = 8 << 20
	}
	cases := []struct {
		dir     byte
		streams int
	}{{'D', 1}, {'U', 4}, {'D', 4}}
	if round%2 == 0 {
		cases[0], cases[2] = cases[2], cases[0]
	}
	for _, s := range cases {
		r.Work = fmt.Sprintf("tcp_%c_%d", s.dir, s.streams)
		streams(r, h, f, pid, s.dir, s.streams, bytes)
	}
	loads := [][2]int{{64, 1000}, {1200, 10000}, {1200, 40000}}
	if round%2 == 0 {
		loads[0], loads[2] = loads[2], loads[0]
	}
	for _, v := range loads {
		r.Work = fmt.Sprintf("udp_%d_%d", v[0], v[1])
		datagrams(r, h, f, pid, v[0], v[1], ms)
	}
}
func selectBench() {
	args := os.Args
	if args[1] == "extended" {
		round, e := strconv.Atoi(args[3])
		fatal(e)
		ms, e := strconv.Atoi(args[6])
		fatal(e)
		extended(args[2], round, args[4], args[5], ms)
		return
	}
	panic("bad extended command")
}
