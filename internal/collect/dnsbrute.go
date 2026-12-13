package collect

import (
	"bufio"
	"context"
	_ "embed"
	"strings"
	"time"

	"zichan/internal/model"
)

//go:embed dict_subdomains.txt
var subdomainDict string

// DictLines 返回内置子域名字典。
func DictLines() []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(subdomainDict))
	for sc.Scan() {
		w := strings.TrimSpace(sc.Text())
		if w != "" && !strings.HasPrefix(w, "#") {
			out = append(out, w)
		}
	}
	return out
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
		dict = DictLines()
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
