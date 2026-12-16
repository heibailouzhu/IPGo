// Command ipgo looks up IP geolocation from a local ipgo.db file.
//
//	ipgo 61.144.235.160        look up one or more IPs (pretty JSON)
//	ipgo -t 8.8.8.8            one-line text output
//	echo 1.1.1.1 | ipgo        batch lookup from a pipe
//	ipgo                       show egress IP and its geolocation
//	ipgo version               program and database version
//	ipgo help                  usage
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/heibailouzhu/IPGo"
)

var version = "0.1.0-dev"

const usage = `ipgo - 本地 IP 归属查询（离线，无需联网）

用法：
  ipgo <IP> [IP...]        查询一个或多个 IP（格式化 JSON）
  ipgo -t <IP>             一行文本输出
  echo <IP> | ipgo         管道批量查询（每行一个 IP，每行一条 JSON）
  ipgo                     显示本机出口 IP 及归属
  ipgo myip                查本机出口 IP 并显示其归属（需联网）
  ipgo version             显示程序与数据库版本
  ipgo help                显示本帮助

选项：
  --db <path>              指定 ipgo.db 路径
  -t                       一行文本输出（默认格式化 JSON）

数据库查找顺序：--db 参数 > 环境变量 IPGO_DB > 程序同目录 ipgo.db > ~/.ipgo/ipgo.db

示例：
  ipgo 61.144.235.160
  ipgo 8.8.8.8 2400:3200::1
`

func findDB(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if env := os.Getenv("IPGO_DB"); env != "" {
		return env, nil
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "ipgo.db")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	home, err := os.UserHomeDir()
	if err == nil {
		p := filepath.Join(home, ".ipgo", "ipgo.db")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("找不到 ipgo.db（用 --db 指定、设 IPGO_DB、把 ipgo.db 放到程序同目录或 ~/.ipgo/）")
}

type jsonRecord struct {
	IP          string   `json:"ip"`
	Country     string   `json:"country"`
	Region      string   `json:"region"`
	City        string   `json:"city"`
	ISP         string   `json:"isp"`
	ASN         string   `json:"asn,omitempty"`
	Org         string   `json:"org,omitempty"`
	Latitude    *float64 `json:"latitude,omitempty"`
	Longitude   *float64 `json:"longitude,omitempty"`
	Timezone    string   `json:"timezone,omitempty"`
	NetworkType string   `json:"network_type,omitempty"`
	Purity      *int     `json:"purity,omitempty"`
	Confidence  *int     `json:"confidence,omitempty"`
	Flags       []string `json:"flags,omitempty"`
	IPFrom      string   `json:"ip_from"`
	IPTo        string   `json:"ip_to"`
}

var networkTypeCN = map[uint8]string{
	ipgo.NetResidential: "家宽",
	ipgo.NetMobile:      "移动网络",
	ipgo.NetBusiness:    "企业专线",
	ipgo.NetDatacenter:  "机房",
	ipgo.NetCDN:         "CDN",
	ipgo.NetEducation:   "教育网",
	ipgo.NetGovernment:  "政务网",
}

// lookupRecord resolves one IP string to its JSON record.
func lookupRecord(db *ipgo.DB, s string) (jsonRecord, *ipgo.Record, netip.Addr, bool) {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: 不是有效的 IP 地址（输入 help 看用法）\n", s)
		return jsonRecord{}, nil, ip, false
	}
	rec, ok := db.Lookup(ip)
	if !ok {
		fmt.Fprintf(os.Stderr, "%s: 未找到\n", s)
		return jsonRecord{}, nil, ip, false
	}
	jr := jsonRecord{
		IP:       ip.String(),
		Country:  rec.CountryCode,
		Region:   rec.Region,
		City:     rec.City,
		ISP:      rec.ISP,
		Org:      rec.ASOrg,
		Timezone: rec.Timezone,
		Flags:    ipgo.FlagNames(rec.Flags),
		IPFrom:   rec.IPFrom.String(),
		IPTo:     rec.IPTo.String(),
	}
	if rec.ASN != 0 {
		jr.ASN = fmt.Sprintf("AS%d", rec.ASN)
	}
	if rec.HasCoords {
		jr.Latitude = &rec.Latitude
		jr.Longitude = &rec.Longitude
	}
	if rec.Purity >= 0 {
		jr.NetworkType = ipgo.NetworkTypeName(rec.NetworkType)
		jr.Purity = &rec.Purity
		jr.Confidence = &rec.Confidence
	}
	return jr, &rec, ip, true
}

func printText(ip netip.Addr, rec *ipgo.Record) {
	line := fmt.Sprintf("%s  %s %s %s  %s", ip, rec.CountryCode, rec.Region, rec.City, rec.ISP)
	if rec.ASN != 0 {
		line += fmt.Sprintf("  AS%d", rec.ASN)
	}
	if name, ok := networkTypeCN[rec.NetworkType]; ok {
		line += "  " + name
	}
	if rec.Purity >= 0 {
		line += fmt.Sprintf("  纯净度%d", rec.Purity)
	}
	if flags := ipgo.FlagNames(rec.Flags); len(flags) > 0 {
		line += "  [" + strings.Join(flags, ",") + "]"
	}
	line += fmt.Sprintf("  [%s - %s]", rec.IPFrom, rec.IPTo)
	fmt.Println(line)
}

// printLookups prints query results: pretty JSON by default (a single
// object, or an array for several IPs), one-line text with -t.
func printLookups(db *ipgo.DB, addrs []string, textOut bool) bool {
	var records []jsonRecord
	ok := true
	for _, s := range addrs {
		jr, rec, ip, found := lookupRecord(db, s)
		if !found {
			ok = false
			continue
		}
		if textOut {
			printText(ip, rec)
		} else {
			records = append(records, jr)
		}
	}
	if !textOut && len(records) > 0 {
		var out []byte
		var err error
		if len(records) == 1 {
			out, err = json.MarshalIndent(records[0], "", "  ")
		} else {
			out, err = json.MarshalIndent(records, "", "  ")
		}
		if err == nil {
			fmt.Println(string(out))
		}
	}
	return ok
}

func stdinIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// showEgressLine prints the egress IP line shown when ipgo is run
// with no arguments in a terminal, then exits.
func showEgressLine(db *ipgo.DB) {
	ip, err := egressIP(2 * time.Second)
	if err != nil {
		fmt.Printf("本机出口 IP：获取失败（%v）\n", err)
		return
	}
	line := fmt.Sprintf("本机出口 IP：%s", ip)
	if rec, ok := db.Lookup(ip); ok {
		line += fmt.Sprintf("（%s %s %s %s", rec.CountryCode, rec.Region, rec.City, rec.ISP)
		if name, ok := networkTypeCN[rec.NetworkType]; ok {
			line += " " + name
		}
		if rec.Purity >= 0 {
			line += fmt.Sprintf(" 纯净度%d", rec.Purity)
		}
		line += "）"
	}
	fmt.Println(line)
}

// printMyIP shows the egress IP and its geolocation. It is the only
// network-touching feature and runs only on explicit request.
func printMyIP(db *ipgo.DB, textOut bool) bool {
	ip, err := egressIP(3 * time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "获取出口 IP 失败：%v\n", err)
		return false
	}
	if db == nil {
		fmt.Println(ip)
		return true
	}
	return printLookups(db, []string{ip.String()}, textOut)
}

func printVersion(db *ipgo.DB) {
	fmt.Printf("ipgo %s\n", version)
	if db == nil {
		fmt.Println("数据库：未找到 ipgo.db")
		return
	}
	m := db.Manifest()
	v4, v6 := db.Counts()
	fmt.Printf("数据库 %s，构建于 %s\n", m.Version, m.BuildTime)
	fmt.Printf("网段 IPv4=%d IPv6=%d\n", v4, v6)
	fmt.Printf("数据源 %s\n", strings.Join(m.Sources, ", "))
}

func main() {
	fs := flag.NewFlagSet("ipgo", flag.ContinueOnError)
	dbPath := fs.String("db", "", "path to ipgo.db")
	textOut := fs.Bool("t", false, "one-line text output")
	fs.Usage = func() { fmt.Print(usage) }
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	args := fs.Args()

	if len(args) == 1 {
		switch args[0] {
		case "help", "-h", "--help":
			fmt.Print(usage)
			return
		}
	}

	path, dbErr := findDB(*dbPath)
	var db *ipgo.DB
	if dbErr == nil {
		var err error
		db, err = ipgo.Open(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}

	if len(args) == 1 && args[0] == "version" {
		printVersion(db)
		return
	}
	if len(args) == 1 && args[0] == "myip" {
		if !printMyIP(db, *textOut) {
			os.Exit(1)
		}
		return
	}
	if db == nil {
		fmt.Fprintln(os.Stderr, dbErr)
		fmt.Fprint(os.Stderr, usage)
		os.Exit(1)
	}

	if len(args) > 0 {
		if !printLookups(db, args, *textOut) {
			os.Exit(1)
		}
		return
	}

	if stdinIsTerminal() {
		showEgressLine(db)
		return
	}
	// Piped stdin: batch mode, one IP per line.
	sc := bufio.NewScanner(os.Stdin)
	exitCode := 0
	seen := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		seen = true
		jr, rec, ip, found := lookupRecord(db, line)
		if !found {
			exitCode = 1
			continue
		}
		if *textOut {
			printText(ip, rec)
		} else if out, err := json.Marshal(jr); err == nil {
			fmt.Println(string(out))
		}
	}
	if !seen {
		fmt.Print(usage)
	}
	os.Exit(exitCode)
}
