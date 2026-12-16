package ipgo

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"os"
	"time"
)

// Tuple is the set of fields attached to a range.
type Tuple struct {
	CountryCode string
	Region      string
	City        string
	ISP         string
	ASOrg       string
	Timezone    string
	ASN         uint32
	Latitude    float64
	Longitude   float64
	HasCoords   bool
	NetworkType uint8
	Purity      int // 0-100
	Confidence  int // 0-100
	Flags       uint16
}

type row4 struct {
	ipFrom  uint32
	tupleID uint32
}

type row6 struct {
	ipFrom  [16]byte
	tupleID uint32
}

// Writer builds a .ipgo file. Rows must be added in strictly increasing
// IP order per family.
type Writer struct {
	dicts     [6]map[string]uint32
	dictVals  [6][]string
	tuples    map[tupleKey]uint32
	tupleVals []tupleKey
	rows4     []row4
	rows6     []row6
}

func NewWriter() *Writer {
	w := &Writer{tuples: make(map[tupleKey]uint32)}
	for i := range w.dicts {
		w.dicts[i] = make(map[string]uint32)
	}
	return w
}

func (w *Writer) intern(field int, s string) uint32 {
	if id, ok := w.dicts[field][s]; ok {
		return id
	}
	id := uint32(len(w.dictVals[field]))
	w.dicts[field][s] = id
	w.dictVals[field] = append(w.dictVals[field], s)
	return id
}

type tupleKey struct {
	ids         [6]uint32
	asn         uint32
	lat, lon    int32
	networkType uint8
	purity      uint8
	confidence  uint8
	flags       uint16
}

func clampScore(v int) uint8 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return uint8(v)
}

func (w *Writer) tupleID(t Tuple) uint32 {
	lat, lon := int32(coordUnknown), int32(coordUnknown)
	if t.HasCoords {
		lat = int32(t.Latitude * 1e4)
		lon = int32(t.Longitude * 1e4)
	}
	key := tupleKey{
		ids: [6]uint32{
			w.intern(0, t.CountryCode),
			w.intern(1, t.Region),
			w.intern(2, t.City),
			w.intern(3, t.ISP),
			w.intern(4, t.ASOrg),
			w.intern(5, t.Timezone),
		},
		asn:         t.ASN,
		lat:         lat,
		lon:         lon,
		networkType: t.NetworkType,
		purity:      clampScore(t.Purity),
		confidence:  clampScore(t.Confidence),
		flags:       t.Flags,
	}
	if id, ok := w.tuples[key]; ok {
		return id
	}
	id := uint32(len(w.tupleVals))
	w.tuples[key] = id
	w.tupleVals = append(w.tupleVals, key)
	return id
}

// Add4 adds an IPv4 range starting at ipFrom (host-order integer).
func (w *Writer) Add4(ipFrom uint32, t Tuple) error {
	if n := len(w.rows4); n > 0 && ipFrom <= w.rows4[n-1].ipFrom {
		return fmt.Errorf("ipgo: IPv4 rows out of order at %d", ipFrom)
	}
	w.rows4 = append(w.rows4, row4{ipFrom: ipFrom, tupleID: w.tupleID(t)})
	return nil
}

// Add6 adds an IPv6 range starting at ipFrom.
func (w *Writer) Add6(ipFrom [16]byte, t Tuple) error {
	if n := len(w.rows6); n > 0 {
		prev := w.rows6[n-1].ipFrom
		if compare16(ipFrom, prev) <= 0 {
			return fmt.Errorf("ipgo: IPv6 rows out of order at %x", ipFrom)
		}
	}
	w.rows6 = append(w.rows6, row6{ipFrom: ipFrom, tupleID: w.tupleID(t)})
	return nil
}

func compare16(a, b [16]byte) int {
	for i := 0; i < 16; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Stats reports what was written.
type Stats struct {
	IPv4Rows  int
	IPv6Rows  int
	Tuples    int
	DictSizes [6]int
	FileSize  int64
}

func (w *Writer) validate() error {
	limits := [6]int{256, 65536, 1 << 24, 1 << 24, 1 << 24, 256}
	names := [6]string{"country", "region", "city", "isp", "as_org", "timezone"}
	for i, lim := range limits {
		if len(w.dictVals[i]) > lim {
			return fmt.Errorf("ipgo: %s dictionary has %d entries, format v1 limit is %d",
				names[i], len(w.dictVals[i]), lim)
		}
	}
	return nil
}

// WriteTo serializes the database to path.
func (w *Writer) WriteTo(path string, manifest Manifest) (Stats, error) {
	if err := w.validate(); err != nil {
		return Stats{}, err
	}
	manifest.IPv4Rows = uint64(len(w.rows4))
	manifest.IPv6Rows = uint64(len(w.rows6))
	if manifest.BuildTime == "" {
		manifest.BuildTime = time.Now().UTC().Format(time.RFC3339)
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		return Stats{}, err
	}

	// Build sections.
	sections := make([][]byte, 12)
	man := make([]byte, 4, 4+len(manifestJSON))
	binary.LittleEndian.PutUint32(man, uint32(len(manifestJSON)))
	sections[secManifest] = append(man, manifestJSON...)
	for i := 0; i < 6; i++ {
		sections[secDictCountry+i] = encodeDict(w.dictVals[i])
	}
	sections[secTuples] = encodeTuples(w.tupleVals)
	v4Index, v4Blocks := encodeBlocks4(w.rows4)
	v6Index, v6Blocks := encodeBlocks6(w.rows6)
	sections[secV4Index], sections[secV4Blocks] = v4Index, v4Blocks
	sections[secV6Index], sections[secV6Blocks] = v6Index, v6Blocks

	// Header with section offsets. Block offsets inside indexes are
	// relative to the blocks section start; patch them to absolute.
	offsets := make([]uint64, 12)
	pos := uint64(headerSize)
	for i, s := range sections {
		offsets[i] = pos
		pos += uint64(len(s))
	}
	patchIndexOffsets(sections[secV4Index], 4, offsets[secV4Blocks])
	patchIndexOffsets(sections[secV6Index], 16, offsets[secV6Blocks])

	out := make([]byte, 0, pos+8)
	hdr := make([]byte, headerSize)
	copy(hdr, magic)
	binary.LittleEndian.PutUint16(hdr[4:6], formatVer)
	binary.LittleEndian.PutUint16(hdr[6:8], schemaVer)
	binary.LittleEndian.PutUint64(hdr[8:16], uint64(time.Now().Unix()))
	binary.LittleEndian.PutUint64(hdr[16:24], uint64(len(w.rows4)))
	binary.LittleEndian.PutUint64(hdr[24:32], uint64(len(w.rows6)))
	binary.LittleEndian.PutUint64(hdr[32:40], uint64(len(w.tupleVals)))
	for i, off := range offsets {
		binary.LittleEndian.PutUint64(hdr[40+i*8:48+i*8], off)
	}
	out = append(out, hdr...)
	for _, s := range sections {
		out = append(out, s...)
	}
	crc := crc32.Checksum(out, crc32.MakeTable(crc32.Castagnoli))
	var footer [8]byte
	binary.LittleEndian.PutUint32(footer[:4], crc)
	copy(footer[4:], footerMagic)
	out = append(out, footer[:]...)

	if err := os.WriteFile(path, out, 0o644); err != nil {
		return Stats{}, err
	}
	st := Stats{
		IPv4Rows: len(w.rows4),
		IPv6Rows: len(w.rows6),
		Tuples:   len(w.tupleVals),
		FileSize: int64(len(out)),
	}
	for i := range st.DictSizes {
		st.DictSizes[i] = len(w.dictVals[i])
	}
	return st, nil
}

func encodeDict(vals []string) []byte {
	size := 4 + (len(vals)+1)*4
	for _, v := range vals {
		size += len(v)
	}
	buf := make([]byte, 0, size)
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], uint32(len(vals)))
	buf = append(buf, tmp[:]...)
	off := uint32(0)
	for _, v := range vals {
		binary.LittleEndian.PutUint32(tmp[:], off)
		buf = append(buf, tmp[:]...)
		off += uint32(len(v))
	}
	binary.LittleEndian.PutUint32(tmp[:], off)
	buf = append(buf, tmp[:]...)
	for _, v := range vals {
		buf = append(buf, v...)
	}
	return buf
}

func putU24(b []byte, v uint32) {
	b[0], b[1], b[2] = byte(v), byte(v>>8), byte(v>>16)
}

func encodeTuples(tuples []tupleKey) []byte {
	buf := make([]byte, len(tuples)*tupleSize)
	for i, t := range tuples {
		b := buf[i*tupleSize : (i+1)*tupleSize]
		b[0] = byte(t.ids[0])
		binary.LittleEndian.PutUint16(b[1:3], uint16(t.ids[1]))
		putU24(b[3:6], t.ids[2])
		putU24(b[6:9], t.ids[3])
		putU24(b[9:12], t.ids[4])
		b[12] = byte(t.ids[5])
		putU24(b[13:16], uint32(t.lat))
		putU24(b[16:19], uint32(t.lon))
		binary.LittleEndian.PutUint32(b[19:23], t.asn)
		b[23] = t.networkType
		b[24] = t.purity
		b[25] = t.confidence
		binary.LittleEndian.PutUint16(b[26:28], t.flags)
	}
	return buf
}

func encodeBlocks4(rows []row4) (index, blocks []byte) {
	nBlocks := (len(rows) + blockRows - 1) / blockRows
	index = make([]byte, 4, 4+nBlocks*12)
	binary.LittleEndian.PutUint32(index, uint32(nBlocks))
	var tmp [binary.MaxVarintLen64]byte
	for bi := 0; bi < nBlocks; bi++ {
		start := bi * blockRows
		end := min(start+blockRows, len(rows))
		var ipb [4]byte
		binary.BigEndian.PutUint32(ipb[:], rows[start].ipFrom)
		index = append(index, ipb[:]...)
		var offb [8]byte
		binary.LittleEndian.PutUint64(offb[:], uint64(len(blocks)))
		index = append(index, offb[:]...)
		prev := rows[start].ipFrom
		for r := start; r < end; r++ {
			delta := uint64(rows[r].ipFrom - prev)
			prev = rows[r].ipFrom
			n := binary.PutUvarint(tmp[:], delta)
			blocks = append(blocks, tmp[:n]...)
			n = binary.PutUvarint(tmp[:], uint64(rows[r].tupleID))
			blocks = append(blocks, tmp[:n]...)
		}
	}
	return index, blocks
}

func encodeBlocks6(rows []row6) (index, blocks []byte) {
	nBlocks := (len(rows) + blockRows - 1) / blockRows
	index = make([]byte, 4, 4+nBlocks*24)
	binary.LittleEndian.PutUint32(index, uint32(nBlocks))
	var tmp [binary.MaxVarintLen64]byte
	for bi := 0; bi < nBlocks; bi++ {
		start := bi * blockRows
		end := min(start+blockRows, len(rows))
		index = append(index, rows[start].ipFrom[:]...)
		var offb [8]byte
		binary.LittleEndian.PutUint64(offb[:], uint64(len(blocks)))
		index = append(index, offb[:]...)
		prev := rows[start].ipFrom
		for r := start; r < end; r++ {
			delta := sub16(rows[r].ipFrom, prev)
			prev = rows[r].ipFrom
			// Trim leading zero bytes.
			i := 0
			for i < 16 && delta[i] == 0 {
				i++
			}
			blocks = append(blocks, byte(16-i))
			blocks = append(blocks, delta[i:]...)
			n := binary.PutUvarint(tmp[:], uint64(rows[r].tupleID))
			blocks = append(blocks, tmp[:n]...)
		}
	}
	return index, blocks
}

func sub16(a, b [16]byte) [16]byte {
	var out [16]byte
	borrow := 0
	for i := 15; i >= 0; i-- {
		d := int(a[i]) - int(b[i]) - borrow
		if d < 0 {
			d += 256
			borrow = 1
		} else {
			borrow = 0
		}
		out[i] = byte(d)
	}
	return out
}

func patchIndexOffsets(index []byte, ipLen int, base uint64) {
	count := binary.LittleEndian.Uint32(index[:4])
	p := 4
	for i := uint32(0); i < count; i++ {
		p += ipLen
		rel := binary.LittleEndian.Uint64(index[p : p+8])
		binary.LittleEndian.PutUint64(index[p:p+8], base+rel)
		p += 8
	}
}
