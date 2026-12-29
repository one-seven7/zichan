// entity.go —— 同主体其他主域发现（v6.18.0）。
// 红线（审计前提 3）：本文件只产"候选"字符串——绝不自动解析、探测或写入扫描目标；
// 候选落 candidate_roots 表待人工确认，确认动作在 web 层由用户显式触发。

package collect

import (
	"context"
	"encoding/json"
	"net"
	"regexp"
	"strings"
	"time"
)

// Candidate 候选主域。
type Candidate struct {
	Root       string
	Source     string // txt / san / mx / brand
	Confidence string // high / medium / low
}

// spfDomainRe 从 SPF/redirect 机制里抽取域名（include:/redirect=/exists:）。
var spfDomainRe = regexp.MustCompile(`(?:include:|redirect=|exists:)([A-Za-z0-9._-]+\.[A-Za-z]{2,})`)

// DiscoverEntityCandidates 汇总各线索的候选主域（ctx 仅约束 TXT 查询）。
// extras 为根域资产 extra 的解析结果（键见 ParseEntityExtras）。
func DiscoverEntityCandidates(ctx context.Context, root string, extras map[string][]string) []Candidate {
	txts := []string{}
	tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if txtLines, err := net.DefaultResolver.LookupTXT(tctx, root); err == nil {
		txts = txtLines
	}
	return discoverFromRecords(root, txts, extras)
}

// discoverFromRecords 纯函数主体（便于单测）。
func discoverFromRecords(root string, txts []string, extras map[string][]string) []Candidate {
	out := []Candidate{}
	seen := map[string]bool{root: true}
	add := func(dom, source, conf string) {
		dom = strings.ToLower(strings.Trim(dom, ". "))
		if dom == "" || !strings.Contains(dom, ".") || seen[dom] {
			return
		}
		seen[dom] = true
		out = append(out, Candidate{Root: dom, Source: source, Confidence: conf})
	}
	// 线索一：TXT/SPF 的 include:/redirect=/exists: 机制（高置信——同主体授权发信域）。
	for _, t := range txts {
		for _, m := range spfDomainRe.FindAllStringSubmatch(t, -1) {
			add(rootDomain(m[1]), "txt", "high")
		}
	}
	// 线索二：MX/NS 主机后缀的根域（中置信——邮件/DNS 托管常与主体相关但不必然）。
	for _, key := range []string{"mx", "ns"} {
		for _, h := range extras[key] {
			tok := h
			if f := strings.Fields(h); len(f) > 0 {
				tok = f[len(f)-1] // MX 记录形如 "10 mail.example.com."
			}
			add(rootDomain(strings.TrimSuffix(tok, ".")), "mx", "medium")
		}
	}
	// 线索三：证书 SAN 其它根域（中置信）。
	for _, dom := range extras["san"] {
		add(rootDomain(dom), "san", "medium")
	}
	// 线索四：品牌词 + 常见 TLD 候选（低置信——只产候选绝不爆破）。
	if label := brandLabel(root); label != "" {
		for _, tld := range []string{"cn", "net", "org", "com.cn"} {
			add(label+"."+tld, "brand", "low")
		}
	}
	return out
}

// brandLabel 取根域的二级标签（example.com → example；example.com.cn → example）。
func brandLabel(root string) string {
	rd := rootDomain(root)
	if i := strings.Index(rd, "."); i > 0 {
		return rd[:i]
	}
	return ""
}

// ParseEntityExtras 从资产 extra JSON 提取主体发现需要的列表（dns.mx/dns.ns/san）。
// 结构由 AppendExtra 生成：{"dns":{"mx":[...],"ns":[...]},"san":[...]}。
func ParseEntityExtras(extraJSON string) map[string][]string {
	out := map[string][]string{}
	if extraJSON == "" {
		return out
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(extraJSON), &m); err != nil {
		return out
	}
	pull := func(key string) []string {
		if arr, ok := m[key].([]any); ok {
			var out2 []string
			for _, v := range arr {
				if str, ok2 := v.(string); ok2 && str != "" {
					out2 = append(out2, str)
				}
			}
			return out2
		}
		return nil
	}
	if dns, ok := m["dns"].(map[string]any); ok {
		for _, key := range []string{"mx", "ns"} {
			if arr, ok2 := dns[key].([]any); ok2 {
				var out2 []string
				for _, v := range arr {
					if str, ok3 := v.(string); ok3 && str != "" {
						out2 = append(out2, str)
					}
				}
				out[key] = out2
			}
		}
	}
	out["san"] = pull("san")
	return out
}
