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

// DictLines 返回子域名字典：内置词条 + data/dict_subdomains_custom.txt 自定义词条。
// dataDir 为数据库所在目录（引擎注入），空表示不加载自定义文件。
func DictLines(dataDir string) []string {
	builtin := dictLinesOf(subdomainDict)
	if p := CustomDictPath(dataDir); p != "" {
		if custom := dictLinesFromFile(p); len(custom) > 0 {
			if len(builtin) == 0 {
				return custom
			}
			return append(builtin, custom...)
		}
	}
	return builtin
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
	var hosts []string
	for _, w := range dict {
		hosts = append(hosts, w+"."+tgt.Root)
	}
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
