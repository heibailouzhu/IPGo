// Package ipgo reads and writes the .ipgo IP geolocation database format.
//
// The format stores IPv4 and IPv6 ranges in a single file. Each range row
// is an IP delta plus an ID into a deduplicated table of
// (country, region, city, ISP) tuples, and each tuple field is an ID into
// a string dictionary. See docs/format.md for the full specification.
package ipgo

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"net/netip"
	"os"
	"sort"
)

const (
	magic        = "IPGO"
	footerMagic  = "IPGE"
	formatVer    = 2
	schemaVer    = 2
	headerSize   = 256 // v2; v1 files use 128
	blockRows    = 1024
	tupleSize    = 28 // v2 tuple, see docs/format.md
	coordUnknown = -0x800000
	tupleSizeV1  = 9
)

// Network types stored in v2 tuples.
const (
	NetUnknown = iota
	NetResidential
	NetMobile
	NetBusiness
	NetDatacenter
	NetCDN
	NetEducation
	NetGovernment
)

var networkTypeNames = []string{
	"unknown", "residential", "mobile", "business",
	"datacenter", "cdn", "education", "government",
}

// NetworkTypeName returns the string form of a network type code.
func NetworkTypeName(code uint8) string {
	if int(code) < len(networkTypeNames) {
		return networkTypeNames[code]
	}
	return "unknown"
}

// Tuple flag bits.
const (
	FlagProxy uint16 = 1 << iota
	FlagTor
	FlagCloud
	FlagThreat
	FlagVPN
	FlagNative // registration country matches geolocation country
	FlagBroadcast
)

var flagNames = []struct {
	bit  uint16
	name string
}{
	{FlagProxy, "proxy"}, {FlagTor, "tor"}, {FlagCloud, "cloud"},
	{FlagThreat, "threat"}, {FlagVPN, "vpn"}, {FlagNative, "native"},
	{FlagBroadcast, "broadcast"},
}

// FlagNames expands a flag bitmask into names.
func FlagNames(flags uint16) []string {
	var out []string
	for _, f := range flagNames {
		if flags&f.bit != 0 {
			out = append(out, f.name)
		}
	}
	return out
}

// Record is one lookup result.
type Record struct {
	IPFrom      netip.Addr
	IPTo        netip.Addr
	CountryCode string
	Region      string
	City        string
	ISP         string
	// v2 fields; zero values when reading a v1 file.
	ASN         uint32
	ASOrg       string
	Latitude    float64
	Longitude   float64
	HasCoords   bool
	Timezone    string
	NetworkType uint8
	Purity      int // 0-100, -1 when unknown (v1)
	Confidence  int // 0-100
	Flags       uint16
}

// Manifest describes how a database file was built.
type Manifest struct {
	Version     string   `json:"version"`
	BuildTime   string   `json:"build_time"`
	Sources     []string `json:"sources"`
	IPv4Rows    uint64   `json:"ipv4_rows"`
	IPv6Rows    uint64   `json:"ipv6_rows"`
	Attribution string   `json:"attribution,omitempty"`
}

type header struct {
	buildTime  int64
	ipv4Count  uint64
	ipv6Count  uint64
	tupleCount uint64
	version    int
	offsets    [12]uint64 // manifest, dict x6, tuples, v4Index, v4Blocks, v6Index, v6Blocks
}

const (
	secManifest = iota
	secDictCountry
	secDictRegion
	secDictCity
	secDictISP
	secDictASOrg
	secDictTimezone
	secTuples
	secV4Index
	secV4Blocks
	secV6Index
	secV6Blocks
)

// v1 section order: manifest, dict x4, tuples, v4Index, v4Blocks,
// v6Index, v6Blocks (10 sections, header 128 bytes).

// DB is an opened .ipgo database. It is safe for concurrent lookups.
type DB struct {
	data     []byte
	hdr      header
	manifest Manifest
	dicts    [6]dict
	v4Blocks []blockRef
	v6Blocks []blockRef
}

type dict struct {
	offsets []uint32
	bytes   []byte
}

func (d *dict) get(id uint32) string {
	if int(id)+1 >= len(d.offsets) {
		return ""
	}
	return string(d.bytes[d.offsets[id]:d.offsets[id+1]])
}

type blockRef struct {
	firstIP [16]byte // IPv4 stored in first 4 bytes
	offset  uint64
}

// Open reads a .ipgo file and verifies its checksum.
func Open(path string) (*DB, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse opens a .ipgo database from memory.
func Parse(data []byte) (*DB, error) {
	if len(data) < headerSize+8 {
		return nil, errors.New("ipgo: file too small")
	}
	if string(data[:4]) != magic {
		return nil, errors.New("ipgo: bad magic")
	}
	footer := data[len(data)-8:]
	if string(footer[4:]) != footerMagic {
		return nil, errors.New("ipgo: bad footer")
	}
	wantCRC := binary.LittleEndian.Uint32(footer[:4])
	if crc32.Checksum(data[:len(data)-8], crc32.MakeTable(crc32.Castagnoli)) != wantCRC {
		return nil, errors.New("ipgo: checksum mismatch")
	}
	ver := int(binary.LittleEndian.Uint16(data[4:6]))
	if ver != 1 && ver != formatVer {
		return nil, fmt.Errorf("ipgo: unsupported format version %d", ver)
	}
	db := &DB{data: data}
	db.hdr.version = ver
	db.hdr.buildTime = int64(binary.LittleEndian.Uint64(data[8:16]))
	db.hdr.ipv4Count = binary.LittleEndian.Uint64(data[16:24])
	db.hdr.ipv6Count = binary.LittleEndian.Uint64(data[24:32])
	db.hdr.tupleCount = binary.LittleEndian.Uint64(data[32:40])
	if ver == 1 {
		// Map v1 sections onto v2 indices.
		v1 := make([]uint64, 10)
		for i := range v1 {
			v1[i] = binary.LittleEndian.Uint64(data[40+i*8 : 48+i*8])
		}
		db.hdr.offsets[secManifest] = v1[0]
		db.hdr.offsets[secDictCountry] = v1[1]
		db.hdr.offsets[secDictRegion] = v1[2]
		db.hdr.offsets[secDictCity] = v1[3]
		db.hdr.offsets[secDictISP] = v1[4]
		db.hdr.offsets[secTuples] = v1[5]
		db.hdr.offsets[secV4Index] = v1[6]
		db.hdr.offsets[secV4Blocks] = v1[7]
		db.hdr.offsets[secV6Index] = v1[8]
		db.hdr.offsets[secV6Blocks] = v1[9]
	} else {
		for i := range db.hdr.offsets {
			db.hdr.offsets[i] = binary.LittleEndian.Uint64(data[40+i*8 : 48+i*8])
		}
	}
	// Manifest: u32 length + JSON.
	mo := db.hdr.offsets[secManifest]
	mlen := binary.LittleEndian.Uint32(data[mo : mo+4])
	if err := json.Unmarshal(data[mo+4:mo+4+uint64(mlen)], &db.manifest); err != nil {
		return nil, fmt.Errorf("ipgo: bad manifest: %w", err)
	}
	nDict := 6
	if ver == 1 {
		nDict = 4
	}
	for i := 0; i < nDict; i++ {
		db.dicts[i] = parseDict(data, db.hdr.offsets[secDictCountry+i])
	}
	db.v4Blocks = parseIndex(data, db.hdr.offsets[secV4Index], 4)
	db.v6Blocks = parseIndex(data, db.hdr.offsets[secV6Index], 16)
	return db, nil
}

func parseDict(data []byte, off uint64) dict {
	count := binary.LittleEndian.Uint32(data[off : off+4])
	offsets := make([]uint32, count+1)
	for i := range offsets {
		offsets[i] = binary.LittleEndian.Uint32(data[off+4+uint64(i)*4 : off+8+uint64(i)*4])
	}
	start := off + 4 + uint64(count+1)*4
	return dict{offsets: offsets, bytes: data[start : start+uint64(offsets[count])]}
}

func parseIndex(data []byte, off uint64, ipLen int) []blockRef {
	count := binary.LittleEndian.Uint32(data[off : off+4])
	blocks := make([]blockRef, count)
	p := off + 4
	for i := range blocks {
		copy(blocks[i].firstIP[:], data[p:p+uint64(ipLen)])
		p += uint64(ipLen)
		blocks[i].offset = binary.LittleEndian.Uint64(data[p : p+8])
		p += 8
	}
	return blocks
}

// Manifest returns the build manifest stored in the file.
func (db *DB) Manifest() Manifest { return db.manifest }

// Counts returns the number of IPv4 and IPv6 ranges.
func (db *DB) Counts() (uint64, uint64) { return db.hdr.ipv4Count, db.hdr.ipv6Count }

func u24(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16
}

func i24(b []byte) int32 {
	v := int32(u24(b))
	if v&0x800000 != 0 {
		v -= 1 << 24
	}
	return v
}

func (db *DB) record(tupleID uint32, from, to netip.Addr) Record {
	if db.hdr.version == 1 {
		off := db.hdr.offsets[secTuples] + uint64(tupleID)*tupleSizeV1
		b := db.data[off : off+tupleSizeV1]
		return Record{
			IPFrom:      from,
			IPTo:        to,
			CountryCode: db.dicts[0].get(uint32(b[0])),
			Region:      db.dicts[1].get(uint32(binary.LittleEndian.Uint16(b[1:3]))),
			City:        db.dicts[2].get(u24(b[3:6])),
			ISP:         db.dicts[3].get(u24(b[6:9])),
			Purity:      -1,
		}
	}
	off := db.hdr.offsets[secTuples] + uint64(tupleID)*tupleSize
	b := db.data[off : off+tupleSize]
	lat := i24(b[13:16])
	lon := i24(b[16:19])
	rec := Record{
		IPFrom:      from,
		IPTo:        to,
		CountryCode: db.dicts[0].get(uint32(b[0])),
		Region:      db.dicts[1].get(uint32(binary.LittleEndian.Uint16(b[1:3]))),
		City:        db.dicts[2].get(u24(b[3:6])),
		ISP:         db.dicts[3].get(u24(b[6:9])),
		ASOrg:       db.dicts[4].get(u24(b[9:12])),
		Timezone:    db.dicts[5].get(uint32(b[12])),
		ASN:         binary.LittleEndian.Uint32(b[19:23]),
		NetworkType: b[23],
		Purity:      int(b[24]),
		Confidence:  int(b[25]),
		Flags:       binary.LittleEndian.Uint16(b[26:28]),
	}
	if lat != coordUnknown && lon != coordUnknown {
		rec.Latitude = float64(lat) / 1e4
		rec.Longitude = float64(lon) / 1e4
		rec.HasCoords = true
	}
	return rec
}

// Lookup finds the range containing ip. IPv4-mapped IPv6 addresses are
// looked up in the IPv4 section.
func (db *DB) Lookup(ip netip.Addr) (Record, bool) {
	ip = ip.Unmap()
	if ip.Is4() {
		return db.lookup4(ip)
	}
	return db.lookup6(ip)
}

func (db *DB) lookup4(ip netip.Addr) (Record, bool) {
	if len(db.v4Blocks) == 0 {
		return Record{}, false
	}
	target := binary.BigEndian.Uint32(ip.AsSlice())
	bi := sort.Search(len(db.v4Blocks), func(i int) bool {
		return binary.BigEndian.Uint32(db.v4Blocks[i].firstIP[:4]) > target
	}) - 1
	if bi < 0 {
		return Record{}, false
	}
	rows := blockRowCount(db.hdr.ipv4Count, bi)
	p := db.v4Blocks[bi].offset
	cur := binary.BigEndian.Uint32(db.v4Blocks[bi].firstIP[:4])
	var start, nextFrom uint32
	var tupleID uint64
	found := false
	for r := 0; r < rows; r++ {
		delta, n := binary.Uvarint(db.data[p:])
		p += uint64(n)
		tid, n := binary.Uvarint(db.data[p:])
		p += uint64(n)
		if r > 0 {
			cur += uint32(delta)
		}
		if cur > target {
			nextFrom = cur
			break
		}
		start, tupleID, found = cur, tid, true
		if r == rows-1 && bi+1 < len(db.v4Blocks) {
			nextFrom = binary.BigEndian.Uint32(db.v4Blocks[bi+1].firstIP[:4])
		}
	}
	if !found {
		return Record{}, false
	}
	var fromB, toB [4]byte
	binary.BigEndian.PutUint32(fromB[:], start)
	if nextFrom == 0 {
		toB = [4]byte{255, 255, 255, 255}
	} else {
		binary.BigEndian.PutUint32(toB[:], nextFrom-1)
	}
	return db.record(uint32(tupleID), netip.AddrFrom4(fromB), netip.AddrFrom4(toB)), true
}

func blockRowCount(total uint64, blockIdx int) int {
	remaining := total - uint64(blockIdx)*blockRows
	if remaining > blockRows {
		return blockRows
	}
	return int(remaining)
}
