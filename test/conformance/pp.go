package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"strings"
	"time"
)

// ppPort is a TCP upstream that answers each connection with what its PROXY
// protocol header said, so stream cases compare the header nginx and the
// proxy send. The source port and so the CRC32C differ per connection: the
// answer names the source port's presence and whether the CRC checked out.
const ppPort = 18479

func startPP() (net.Listener, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", ppPort))
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go servePP(c)
		}
	}()
	return ln, nil
}

func servePP(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	header := ppDescribe(br)
	// Each stream-pp request sends one byte after the header. It may arrive
	// separately. Closing with unread data can reset TCP and lose the reply.
	if _, err := br.ReadByte(); err != nil {
		return
	}
	io.WriteString(c, header+"\n")
}

var ppSignature = []byte("\r\n\r\n\x00\r\nQUIT\n")

func ppDescribe(br *bufio.Reader) string {
	head, err := br.Peek(16)
	if err != nil {
		line, _ := br.ReadString('\n')
		return "short " + strings.TrimSpace(line)
	}
	if !bytes.Equal(head[:12], ppSignature) {
		line, _ := br.ReadString('\n')
		f := strings.Fields(line)
		if len(f) == 6 {
			f[4] = "port" // the client's ephemeral port
		}
		return strings.Join(f, " ")
	}
	n := int(binary.BigEndian.Uint16(head[14:16]))
	buf := make([]byte, 16+n)
	if _, err := io.ReadFull(br, buf); err != nil {
		return "short v2"
	}
	out := fmt.Sprintf("v2 cmd=%x fam=%x", buf[12], buf[13])
	p := buf[16:]
	switch buf[13] >> 4 {
	case 1:
		out += fmt.Sprintf(" %s>%s:%d", net.IP(p[0:4]), net.IP(p[4:8]), binary.BigEndian.Uint16(p[10:12]))
		p = p[12:]
	case 2:
		out += fmt.Sprintf(" %s>%s:%d", net.IP(p[0:16]), net.IP(p[16:32]), binary.BigEndian.Uint16(p[34:36]))
		p = p[36:]
	}
	out += ppTLVs(p, buf)
	return out
}

func ppTLVs(p, whole []byte) string {
	out := ""
	for len(p) >= 3 {
		t, n := p[0], int(binary.BigEndian.Uint16(p[1:3]))
		if len(p) < 3+n {
			return out + " truncated"
		}
		v := p[3 : 3+n]
		switch t {
		case 0x03:
			zeroed := bytes.Clone(whole)
			off := len(whole) - len(p) + 3
			copy(zeroed[off:off+4], []byte{0, 0, 0, 0})
			ok := crc32.Checksum(zeroed, crc32.MakeTable(crc32.Castagnoli)) == binary.BigEndian.Uint32(v)
			out += fmt.Sprintf(" crc=%t", ok)
		case 0x20:
			out += fmt.Sprintf(" ssl(client=%d verify=%d", v[0], binary.BigEndian.Uint32(v[1:5])) + ppTLVs(v[5:], nil) + ")"
		default:
			out += fmt.Sprintf(" %x=%q", t, v)
		}
		p = p[3+n:]
	}
	return out
}
