package collect

import (
	"bufio"
	"context"
	_ "embed"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zichan/internal/model"
)

//go:embed dict_subdomains.txt
var subdomainDict string

// DictLines 返回子域名字典：内置词条 + data/dict_subdomains_custom.txt 自定义词条
// + 调用方叠加词条（可变参数，如项目导入字典），忽略空值与重复、保序先到先得。
// dataDir 为数据库所在目录（引擎注入），空表示不加载自定义文件。
// 顺序约定（v6.5）：先扫系统（内置）字典，再扫自定义字典，最后扫导入字典；
// 采集出的资产由引擎统一去重（host|ip|port|service）。
func DictLines(dataDir string, in ...[]string) []string {
	merged := dictLinesOf(subdomainDict) // 内置字典在最前
	seen := map[string]bool{}
	for _, w := range merged {
		seen[w] = true
	}
	add := func(words []string) {
		for _, w := range words {
			w = strings.TrimSpace(w)
			if w == "" || seen[w] {
				continue
			}
			seen[w] = true
			merged = append(merged, w)
		}
	}
	if p := CustomDictPath(dataDir); p != "" {
		add(dictLinesFromFile(p)) // 数据目录旁路自定义字典次之
	}
	for _, extra := range in {
		add(extra) // 调用方叠加词条（导入字典等）殿后
	}
	return merged
}

// dictLinesOf 解析字典文本为词条列表（去空行与 # 注释行）。
func dictLinesOf(text string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		w := strings.TrimSpace(sc.Text())
		if w != "" && !strings.HasPrefix(w, "#") {
			out = append(out, w)
		}
	}
	return out
}

// dictLinesFromFile 读取磁盘字典文件，不存在或读失败返回 nil（不影响内置字典）。
func dictLinesFromFile(path string) []string {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return dictLinesOf(string(data))
}

// CustomDictPath 返回自定义子域名字典文件路径（baseDir 为空时返回空串，即禁用）。
// baseDir 一般传数据库所在目录（引擎注入 dataDir），Windows/Linux 通用。
func CustomDictPath(baseDir string) string {
	if baseDir == "" {
		return ""
	}
	return filepath.Join(baseDir, "dict_subdomains_custom.txt")
}

// DNSBruteCollector 内置字典子域名爆破采集器。
type DNSBruteCollector struct{}

// Name 实现 Collector。
func (d *DNSBruteCollector) Name() string { return SrcDNSBrute }

// Collect 实现 Collector。对每个候选子域名做 DoH 解析，解析成功即视为存在。
func (d *DNSBruteCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if tgt.IsIP || tgt.Root == "" {
		return nil, nil
	}
	dict := opt.Dictionary
	if len(dict) == 0 {
		dict = DictLines("data") // 兜底：默认布局数据库在 data/ 下，自定义字典随目录加载
	}
	r := NewDNSResolver(maxInt(1, opt.DNSConcurrency), 5*time.Second)
	// v6.6.1：先探测泛解析——泛解析域名下字典 1538 项会全部「解析成功」，
	// 全部挤进候选主机池又在 resolve 阶段被丢弃，纯浪费一整轮全字典解析。
	// 探测到泛解析池时直接跳过爆破（泛解析子域由 resolve 阶段过滤）。
	if wc := r.DetectWildcard(ctx, tgt.Root); len(wc) > 0 {
		if ctx.Err() != nil {
			return nil, nil
		}
		opt.Logf("[dnsbrute] %s 检测到泛解析（随机子域可解析），跳过字典爆破", tgt.Root)
		return nil, nil
	}
	var hosts []string
	// v6.9.0 子域变异（alterx 思路）：对项目历史子域的首段标签做组合变异
	//（dev/uat/api/v2 等前后缀拼接），与字典合并去重后参与爆破。
	if len(opt.KnownPrefixes) > 0 {
		perms := permuteLabels(opt.KnownPrefixes)
		if len(perms) > 0 {
			opt.Logf("[dnsbrute] %s 已知前缀 %d 个生成变异词 %d 个", tgt.Root, len(opt.KnownPrefixes), len(perms))
			hosts = append(hosts, perms...)
		}
	}
	for _, w := range dict {
		hosts = append(hosts, w+"."+tgt.Root)
	}
	// v6.16.0 fix: dedupe BEFORE resolving - permute+dict overlap used to be
	// queried twice (dedupe ran after ResolveMany and its result was never used).
	hosts = dedupeHosts(hosts)
	results := r.ResolveMany(ctx, hosts, nil)
	var assets []*model.Asset
	for _, res := range results {
		for _, ip := range res.IPs {
			a := domainAsset(proj.ID, tgt.Root, res.Host, SrcDNSBrute)
			a.IP = ip
			assets = append(assets, a)
			break // 每主机取首个 IP 即可，详细 IP 由 resolve 阶段补全
		}
	}
	opt.Logf("[dnsbrute] %s 字典 %d 项，命中 %d", tgt.Root, len(hosts), len(assets))
	return assets, nil
}

// dedupeHosts 候选主机去重（v6.10.0：变异词与字典可能有交集）。
func dedupeHosts(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range in {
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// permuteLabels 对已知子域首段标签生成组合变异词（v6.9.0，alterx 思路）。
// 规则：12 个常用后缀的 前缀/后缀 双向拼接 + 数字递增，去重后 cap 500。
func permuteLabels(prefixes []string) []string {
	if len(prefixes) > 50 {
		prefixes = prefixes[:50]
	}
	suffixes := []string{"dev", "test", "uat", "prod", "pre", "gray", "api", "new", "old", "v2", "backup", "internal"}
	seen := map[string]bool{}
	var out []string
	add := func(w string) {
		if w != "" && !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	for _, p := range prefixes {
		if p == "" || len(p) > 30 || IsIPv4(p) {
			continue
		}
		for _, sfx := range suffixes {
			add(p + "-" + sfx)
			add(sfx + "-" + p)
		}
		add(p + "1")
		add(p + "2")
		add(p + "-old")
	}
	if len(out) > 500 {
		out = out[:500]
	}
	return out
}
