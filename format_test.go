package ipgo

import (
	"net/netip"
	"path/filepath"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	w := NewWriter()
	rows4 := []struct {
		ip uint32
		t  Tuple
	}{
		{0x00000000, Tuple{CountryCode: "", Region: "", City: "", ISP: "Reserved"}},
		{0x01010100, Tuple{CountryCode: "AU", Region: "Queensland", City: "Brisbane", ISP: "Example ISP"}},
		{0x08080800, Tuple{CountryCode: "US", Region: "California", City: "Mountain View", ISP: "Google LLC"}},
		{0x3d90eb00, Tuple{CountryCode: "CN", Region: "Guangdong", City: "Shenzhen", ISP: "China Telecom"}},
	}
	for _, r := range rows4 {
		if err := w.Add4(r.ip, r.t); err != nil {
			t.Fatal(err)
		}
	}
	v6a := netip.MustParseAddr("2001:db8::").As16()
	v6b := netip.MustParseAddr("2400:3200::").As16()
	if err := w.Add6(v6a, Tuple{CountryCode: "ZZ", Region: "Doc", City: "Example", ISP: "Doc ISP"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Add6(v6b, Tuple{CountryCode: "CN", Region: "Zhejiang", City: "Hangzhou", ISP: "Aliyun", ASN: 45102, ASOrg: "Alibaba", Timezone: "Asia/Shanghai", Latitude: 30.2741, Longitude: 120.1551, HasCoords: true, NetworkType: NetDatacenter, Purity: 75, Confidence: 90, Flags: FlagCloud}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "test.db")
	st, err := w.WriteTo(path, Manifest{Version: "test", Sources: []string{"unit"}})
	if err != nil {
		t.Fatal(err)
	}
	if st.IPv4Rows != 4 || st.IPv6Rows != 2 {
		t.Fatalf("stats %+v", st)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ip, country, city, isp string
	}{
		{"1.1.1.1", "AU", "Brisbane", "Example ISP"},
		{"8.8.8.8", "US", "Mountain View", "Google LLC"},
		{"61.144.235.160", "CN", "Shenzhen", "China Telecom"},
		{"::ffff:8.8.8.8", "US", "Mountain View", "Google LLC"},
		{"2001:db8::1", "ZZ", "Example", "Doc ISP"},
		{"2400:3200::1", "CN", "Hangzhou", "Aliyun"},
		{"255.255.255.255", "CN", "Shenzhen", "China Telecom"},
	}
	for _, c := range cases {
		rec, ok := db.Lookup(netip.MustParseAddr(c.ip))
		if !ok {
			t.Errorf("%s: not found", c.ip)
			continue
		}
		if rec.CountryCode != c.country || rec.City != c.city || rec.ISP != c.isp {
			t.Errorf("%s: got %+v", c.ip, rec)
		}
	}
	rec, _ := db.Lookup(netip.MustParseAddr("8.8.8.8"))
	if rec.IPFrom.String() != "8.8.8.0" || rec.IPTo.String() != "61.144.234.255" {
		t.Errorf("range %s - %s", rec.IPFrom, rec.IPTo)
	}
	rec6, _ := db.Lookup(netip.MustParseAddr("2400:3200::1"))
	if rec6.ASN != 45102 || rec6.ASOrg != "Alibaba" || rec6.Purity != 75 ||
		rec6.NetworkType != NetDatacenter || !rec6.HasCoords ||
		rec6.Timezone != "Asia/Shanghai" || rec6.Flags&FlagCloud == 0 {
		t.Errorf("v2 fields %+v", rec6)
	}
	if m := db.Manifest(); m.Version != "test" {
		t.Errorf("manifest %+v", m)
	}
}

func TestOutOfOrder(t *testing.T) {
	w := NewWriter()
	_ = w.Add4(100, Tuple{})
	if err := w.Add4(100, Tuple{}); err == nil {
		t.Fatal("expected error")
	}
}
