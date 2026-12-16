package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Self-update from GitHub Releases (heibailouzhu/IPGo). The database
// file is not touched; it is distributed separately.

const updateRepo = "heibailouzhu/IPGo"

var updateAPIBase = "https://api.github.com"
var updateDownloadBase = "https://github.com"

func assetName() string {
	if runtime.GOOS == "windows" {
		return fmt.Sprintf("ipgo-%s-%s.zip", runtime.GOOS, runtime.GOARCH)
	}
	return fmt.Sprintf("ipgo-%s-%s.tar.gz", runtime.GOOS, runtime.GOARCH)
}

// parseVersion turns "v1.2.3" into comparable parts; ok=false for
// dev or otherwise unparseable versions.
func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func newerVersion(latest, current string) bool {
	l, lok := parseVersion(latest)
	c, cok := parseVersion(current)
	if !lok {
		return false
	}
	if !cok {
		return true // dev build: any release is newer
	}
	for i := 0; i < 3; i++ {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}

func fetchLatestTag(client *http.Client) (string, error) {
	url := fmt.Sprintf("%s/repos/%s/releases/latest", updateAPIBase, updateRepo)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub 返回 %s（仓库还没有发布 release？）", resp.Status)
	}
	var body struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", err
	}
	if body.TagName == "" {
		return "", fmt.Errorf("GitHub 响应里没有版本号")
	}
	return body.TagName, nil
}

func download(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("下载 %s 失败：%s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}

func verifyChecksum(data []byte, checksums []byte, asset string) error {
	for _, line := range strings.Split(string(checksums), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == asset {
			sum := sha256.Sum256(data)
			if hex.EncodeToString(sum[:]) != fields[0] {
				return fmt.Errorf("校验和不匹配，下载文件可能损坏或被篡改，已中止")
			}
			return nil
		}
	}
	return fmt.Errorf("checksums.txt 里没有 %s 的校验和，已中止", asset)
}

func extractBinary(data []byte, asset string) ([]byte, error) {
	if strings.HasSuffix(asset, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if filepath.Base(f.Name) == "ipgo.exe" {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(io.LimitReader(rc, 64<<20))
			}
		}
		return nil, fmt.Errorf("压缩包里没有 ipgo.exe")
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if filepath.Base(hdr.Name) == "ipgo" {
			return io.ReadAll(io.LimitReader(tr, 64<<20))
		}
	}
	return nil, fmt.Errorf("压缩包里没有 ipgo")
}

// replaceSelf swaps the running executable for the new binary. The
// new file lands next to the old one first, then renames over it
// (atomic on Unix; on Windows the running exe is moved aside first).
func replaceSelf(newBinary []byte) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	tmp := exe + ".new"
	if err := os.WriteFile(tmp, newBinary, 0o755); err != nil {
		return fmt.Errorf("写入 %s 失败：%w（目录没有写权限？试试 sudo ipgo update）", tmp, err)
	}
	if runtime.GOOS == "windows" {
		old := exe + ".old"
		_ = os.Remove(old)
		if err := os.Rename(exe, old); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		if err := os.Rename(tmp, exe); err != nil {
			_ = os.Rename(old, exe)
			return err
		}
		return nil
	}
	if err := os.Rename(tmp, exe); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func runUpdate(checkOnly bool) bool {
	client := &http.Client{Timeout: 60 * time.Second}
	latest, err := fetchLatestTag(client)
	if err != nil {
		fmt.Fprintf(os.Stderr, "检查更新失败：%v\n", err)
		return false
	}
	if !newerVersion(latest, version) {
		fmt.Printf("已是最新版（当前 %s，最新 %s）\n", version, latest)
		return true
	}
	fmt.Printf("发现新版 %s（当前 %s）\n", latest, version)
	if checkOnly {
		fmt.Println("运行 ipgo update 即可更新")
		return true
	}
	asset := assetName()
	base := fmt.Sprintf("%s/%s/releases/download/%s", updateDownloadBase, updateRepo, latest)
	fmt.Printf("下载 %s…\n", asset)
	data, err := download(client, base+"/"+asset)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}
	checksums, err := download(client, base+"/checksums.txt")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}
	if err := verifyChecksum(data, checksums, asset); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}
	binary, err := extractBinary(data, asset)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}
	if err := replaceSelf(binary); err != nil {
		fmt.Fprintf(os.Stderr, "替换程序失败：%v\n", err)
		return false
	}
	fmt.Printf("已更新到 %s\n", latest)
	return true
}
