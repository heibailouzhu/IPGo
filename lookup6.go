package ipgo

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sort"
)

// IPv6 deltas are stored as a length byte followed by that many big-endian
// bytes. A zero length means a zero delta (first row of a block).

func addDelta(ip *[16]byte, delta []byte) {
	carry := 0
	for i := 0; i < len(delta); i++ {
		idx := 15 - i
		sum := int(ip[idx]) + int(delta[len(delta)-1-i]) + carry
		ip[idx] = byte(sum)
		carry = sum >> 8
	}
	for idx := 15 - len(delta); carry > 0 && idx >= 0; idx-- {
		sum := int(ip[idx]) + carry
		ip[idx] = byte(sum)
		carry = sum >> 8
	}
}

func subOne(ip [16]byte) [16]byte {
	for i := 15; i >= 0; i-- {
		if ip[i] > 0 {
			ip[i]--
			break
		}
		ip[i] = 255
	}
	return ip
}

func (db *DB) lookup6(ip netip.Addr) (Record, bool) {
	if len(db.v6Blocks) == 0 {
		return Record{}, false
	}
	target := ip.As16()
	bi := sort.Search(len(db.v6Blocks), func(i int) bool {
		return bytes.Compare(db.v6Blocks[i].firstIP[:], target[:]) > 0
	}) - 1
	if bi < 0 {
		return Record{}, false
	}
	rows := blockRowCount(db.hdr.ipv6Count, bi)
	p := db.v6Blocks[bi].offset
	cur := db.v6Blocks[bi].firstIP
	var start, nextFrom [16]byte
	var tupleID uint64
	found := false
	hasNext := false
	for r := 0; r < rows; r++ {
		dlen := int(db.data[p])
		p++
		delta := db.data[p : p+uint64(dlen)]
		p += uint64(dlen)
		tid, n := binary.Uvarint(db.data[p:])
		p += uint64(n)
		if r > 0 {
			addDelta(&cur, delta)
		}
		if bytes.Compare(cur[:], target[:]) > 0 {
			nextFrom, hasNext = cur, true
			break
		}
		start, tupleID, found = cur, tid, true
		if r == rows-1 && bi+1 < len(db.v6Blocks) {
			nextFrom, hasNext = db.v6Blocks[bi+1].firstIP, true
		}
	}
	if !found {
		return Record{}, false
	}
	to := [16]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	if hasNext {
		to = subOne(nextFrom)
	}
	return db.record(uint32(tupleID), netip.AddrFrom16(start), netip.AddrFrom16(to)), true
}
