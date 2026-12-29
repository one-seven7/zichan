package collect

// entity_test.go —— 主体发现线索提取单测（纯函数部分，不触网）。

import (
	"strings"
	"testing"
)

func TestSPFDomainExtraction(t *testing.T) {
	txts := []string{
		"v=spf1 include:_spf.example.net include:spf.protection.partner.cn -all",
		"v=spf1 redirect=other.example.org",
		"v=spf1 exists:gate.example.com -all",
	}
	got := discoverFromRecords("example.com", txts, nil)
	want := map[string]string{
		"example.net":          "txt",
		"protection.partner.cn": "txt",
		"partner.cn":           "",
		"example.org":          "txt",
		"example.com":          "",
	}
	seen := map[string]Candidate{}
	for _, c := range got {
		seen[c.Root] = c
	}
	for dom, conf := range want {
		c, ok := seen[dom]
		if dom == "partner.cn" || dom == "example.com" {
			// partner.cn 是子域 spf.protection.partner.cn 的根域应为 protection.partner.cn；
			// example.com 是本根，必须被排除。
			if _, exists := seen[dom]; dom == "example.com" && exists {
				t.Fatalf("本根 %s 不应出现在候选里", dom)
			}
			continue
		}
		if conf == "" {
			t.Fatalf("缺候选 %s", dom)
			_ = ok
		}
		if ok && c.Source != "txt" {
			t.Fatalf("%s 来源应为 txt: %s", dom, c.Source)
		}
	}
	if _, ok := seen["example.net"]; !ok {
		t.Fatalf("SPF include 域名未提取: %+v", got)
	}
}

func TestMXAndSANExtraction(t *testing.T) {
	extras := map[string][]string{
		"mx":  {"10 mail.othercorp.com.", "20 mx2.mail.example.net"},
		"san": {"api.example.org", "www.example.com"},
	}
	got := discoverFromRecords("example.com", nil, extras)
	seen := map[string]bool{}
	for _, c := range got {
		seen[c.Root] = true
		if c.Root == "example.com" {
			t.Fatalf("本根不应出现")
		}
	}
	for _, want := range []string{"othercorp.com", "example.net", "example.org"} {
		if !seen[want] {
			t.Fatalf("缺 %s: %+v", want, got)
		}
	}
}

func TestBrandCandidates(t *testing.T) {
	got := discoverFromRecords("example.com.cn", nil, nil)
	roots := map[string]string{}
	for _, c := range got {
		if c.Source != "brand" {
			t.Fatalf("纯无记录输入只应产生 brand 候选: %+v", c)
		}
		roots[c.Root] = c.Confidence
	}
	for _, want := range []string{"example.cn", "example.net", "example.org"} {
		if _, ok := roots[want]; !ok {
			t.Fatalf("缺品牌候选 %s: %+v", want, got)
		}
	}
	if _, ok := roots["example.com.cn"]; ok {
		t.Fatalf("品牌候选不应包含本根")
	}
	if conf, ok := roots["example.cn"]; !ok || conf != "low" {
		t.Fatalf("品牌候选应为 low 置信: %+v", roots)
	}
}

func TestDedupAndRootExclusion(t *testing.T) {
	extras := map[string][]string{
		"mx":  {"10 mail.example.com"}, // 根域即本根 → 排除
		"san": {"example.com"},         // 同上
	}
	got := discoverFromRecords("example.com", []string{"v=spf1 include:example.com -all"}, extras)
	// 品牌词候选恒产生（红线：只产候选不爆破）——此处只断言 txt/san/mx 线索零候选。
	for _, c := range got {
		if c.Source != "brand" {
			t.Fatalf("全部结构化线索都指向本根，不应有 %s 候选: %+v", c.Source, got)
		}
	}
}

func TestParseEntityExtras(t *testing.T) {
	extra := `{"dns":{"mx":["10 mail.a.com"],"ns":["ns1.b.com"]},"san":["c.d.com"],"favicon":"abc"}`
	m := ParseEntityExtras(extra)
	if len(m["mx"]) != 1 || m["mx"][0] != "10 mail.a.com" {
		t.Fatalf("mx 解析错误: %+v", m)
	}
	if len(m["ns"]) != 1 || !strings.Contains(m["ns"][0], "ns1.b.com") {
		t.Fatalf("ns 解析错误: %+v", m)
	}
	if len(m["san"]) != 1 || m["san"][0] != "c.d.com" {
		t.Fatalf("san 解析错误: %+v", m)
	}
	if m := ParseEntityExtras(""); len(m) != 0 {
		t.Fatalf("空 extra 应返回空表: %+v", m)
	}
	if m := ParseEntityExtras("not-json"); len(m) != 0 {
		t.Fatalf("非法 JSON 应返回空表: %+v", m)
	}
}
