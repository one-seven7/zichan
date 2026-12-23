// asn.go —— IP 归属 ASN 标注（v6.17.0）。
// 通过 Team Cymru 公共 ASN 服务（origin.asn.cymru.com TXT 记录，免 key）查询
// IP 所属自治域："AS13335 | 1.1.1.0/24 | US | arin | ..."。
// 结果写入资产 extra.asn（"AS13335 (1.1.1.0/24)" 形态）；失败静默跳过。

package collect

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"zichan/internal/model"
)

// ApplyASNScan 对资产 IP 做 ASN 归属标注（v6.17.0）。
// 去重 IP（≤100 个）、8 并发、单 IP 5s 超时、相位总预算 60s；ctx 可中断。
// 已带 asn 标注的资产跳过；TXT 为空/格式不符静默跳过。
func ApplyASNScan(ctx context.Context, assets []*model.Asset, opt Options) {
	ips := make([]string, 0, 64)
	seen := map[string]bool{}
	for _, a := range assets {
		if a.IP == "" || seen[a.IP] {
			continue
		}
		seen[a.IP] = true
		ips = append(ips, a.IP)
	}
	if len(ips) == 0 {
		return
	}
	if len(ips) > 100 {
		ips = ips[:100]
	}
	tctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	var mu sync.Mutex
	results := map[string]string{} // ip -> "AS13335 (1.1.1.0/24)"
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, ip := range ips {
		wg.Add(1)
		sem <- struct{}{}
		go func(ip string) {
			defer wg.Done()
			defer func() { <-sem }()
			actx, acancel := context.WithTimeout(tctx, 5*time.Second)
			txts, err := net.DefaultResolver.LookupTXT(actx, asnReverse(ip)+".origin.asn.cymru.com")
			acancel()
			if err != nil || len(txts) == 0 {
				return
			}
			if asn := parseASN_TXT(txts[0]); asn != "" {
				mu.Lock()
				results[ip] = asn
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()
	if len(results) == 0 {
		return
	}
	n := 0
	for _, a := range assets {
		if asn, ok := results[a.IP]; ok && !strings.Contains(a.Extra, "\"asn\"") {
			a.Extra = AppendExtra(a.Extra, "asn", asn)
			n++
		}
	}
	if n > 0 {
		opt.Logf("[asn] %d 条资产完成归属标注", n)
	}
}

// asnReverse IPv4 反转 octet（"1.2.3.4" → "4.3.2.1"）；非 IPv4 返回原串
// （cymru 对 IPv6 需 nibble 格式，此处不支持 IPv6 归属，直接跳过）。
func asnReverse(ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return ""
	}
	return parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0]
}

// parseASN_TXT 解析 cymru TXT："AS13335 | 1.1.1.0/24 | US | arin | ..." →
// "AS13335 (1.1.1.0/24)"。字段不足/非 AS 开头返回空串。
func parseASN_TXT(txt string) string {
	fields := strings.Split(txt, "|")
	if len(fields) < 2 {
		return ""
	}
	asn := strings.TrimSpace(fields[0])
	cidr := strings.TrimSpace(fields[1])
	if !strings.HasPrefix(asn, "AS") || cidr == "" {
		return ""
	}
	return asn + " (" + cidr + ")"
}
