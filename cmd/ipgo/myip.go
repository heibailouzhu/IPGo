package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

// egressEndpoints return the caller's public IP as plain text. They are
// tried in order with a short timeout; myip is the only ipgo feature
// that touches the network, and only when explicitly requested (or at
// interactive startup, unless IPGO_NO_NET=1).
var egressEndpoints = []string{
	"https://api.ipify.org",
	"https://icanhazip.com",
	"https://ifconfig.me/ip",
}

func egressIP(timeout time.Duration) (netip.Addr, error) {
	if os.Getenv("IPGO_NO_NET") == "1" {
		return netip.Addr{}, fmt.Errorf("已禁用联网（IPGO_NO_NET=1）")
	}
	endpoints := egressEndpoints
	if custom := os.Getenv("IPGO_EGRESS_URL"); custom != "" {
		// Own ipgo-web endpoint first once it exists; public ones stay
		// as fallback.
		endpoints = append([]string{custom}, endpoints...)
	}
	client := &http.Client{Timeout: timeout}
	var failures []string
	for _, url := range endpoints {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			cancel()
			failures = append(failures, fmt.Sprintf("%s: %v", url, err))
			continue
		}
		req.Header.Set("User-Agent", "ipgo/"+version)
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			failures = append(failures, fmt.Sprintf("%s: %v", url, err))
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		cancel()
		if err != nil || resp.StatusCode != http.StatusOK {
			failures = append(failures, fmt.Sprintf("%s 返回 HTTP %d", url, resp.StatusCode))
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(string(body)))
		if err == nil {
			return ip, nil
		}
		failures = append(failures, fmt.Sprintf("%s 返回内容不是 IP", url))
	}
	return netip.Addr{}, fmt.Errorf("出口 IP 服务均不通：%s", strings.Join(failures, "；"))
}

// unwrapErr trims the verbose url.Error wrapper down to the cause.
func unwrapErr(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		return uerr.Err
	}
	return err
}
