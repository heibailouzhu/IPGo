package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
)

func TestNewerVersion(t *testing.T) {
	cases := []struct {
		latest, current string
		want            bool
	}{
		{"v0.2.0", "v0.1.0", true},
		{"v0.1.0", "v0.1.0", false},
		{"v0.1.0", "v0.2.0", false},
		{"v1.0.0", "0.1.0-dev", true},
		{"v0.1.10", "v0.1.9", true},
		{"junk", "v0.1.0", false},
	}
	for _, c := range cases {
		if got := newerVersion(c.latest, c.current); got != c.want {
			t.Errorf("newerVersion(%q,%q)=%v want %v", c.latest, c.current, got, c.want)
		}
	}
}

func TestVerifyAndExtract(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	payload := []byte("fake-binary")
	_ = tw.WriteHeader(&tar.Header{Name: "ipgo", Mode: 0o755, Size: int64(len(payload))})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gz.Close()

	sum := sha256.Sum256(buf.Bytes())
	checksums := []byte(fmt.Sprintf("%s  ipgo-linux-amd64.tar.gz\n", hex.EncodeToString(sum[:])))
	if err := verifyChecksum(buf.Bytes(), checksums, "ipgo-linux-amd64.tar.gz"); err != nil {
		t.Fatal(err)
	}
	if err := verifyChecksum([]byte("tampered"), checksums, "ipgo-linux-amd64.tar.gz"); err == nil {
		t.Fatal("tampered data passed checksum")
	}
	got, err := extractBinary(buf.Bytes(), "ipgo-linux-amd64.tar.gz")
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("extract=%q err=%v", got, err)
	}
}
