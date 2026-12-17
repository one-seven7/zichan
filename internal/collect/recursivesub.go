package collect

// recursivesub.go — 递归子域发现（v6.7.1，一层）：对首轮发现的子域再过一遍
// crt.sh 被动查询，挖出 dev.oa.example.com 这类深层子域。默认关闭
//（设置 recursive_subdomain=1 开启）——crt.sh 单查询最长 45s，成本可观。

import (
	"context"
	"strings"
	"sync"

	"zichan/internal/model"
)

// RunRecursiveSubdomains 对已发现的子域候选做一层递归（crt.sh），
// 返回新发现的同根域候选（已含 root 过滤与去重）。
// hosts 为首轮子域发现产物；root 为归属根域；depth 1/2（2=对一层结果再做一层，候选减半防爆炸）。
func RunRecursiveSubdomains(ctx context.Context, proj *model.Project, root string, hosts []string, opt Options, depth int) []string {
	if depth < 1 {
		depth = 1
	}
	if depth > 2 {
		depth = 2
	}
	if len(hosts) == 0 || root == "" {
		return nil
	}
	// 取前 20 个候选（排除根域自身）；crt.sh 慢，并发 6，总计最多约 2 分钟。
	var targets []string
	for _, h := range hosts {
		if h != root && !IsIPv4(h) {
			targets = append(targets, h)
		}
		if len(targets) >= 20 {
			break
		}
	}
	if len(targets) == 0 {
		return nil
	}
	opt.Logf("[recursive] %s 对 %d 个子域做一层递归发现（crt.sh）", root, len(targets))
	sem := make(chan struct{}, 6)
	var mu sync.Mutex
	var out []string
	seen := map[string]bool{}
	var wg sync.WaitGroup
	for _, sub := range targets {
		sub := sub
		wg.Add(1)
		sem <- struct{}{}
		go func(sub string) {
			defer wg.Done()
			defer func() { <-sem }()
			// crt.sh 查询：以子域为 root 传入 CrtshCollector
			cc := &CrtshCollector{}
			t := &Target{Raw: sub, Root: sub, Host: sub, IsIP: false}
			assets, err := cc.Collect(ctx, proj, t, opt)
			if err != nil || assets == nil {
				return
			}
			mu.Lock()
			for _, a := range assets {
				h := SanitizeHost(a.Host)
				if h == "" || seen[h] {
					continue
				}
				// 只保留该子域的更深层域名（以 .sub 结尾），过滤同级/无关域名
				if !strings.HasSuffix(h, "."+sub) {
					continue
				}
				seen[h] = true
				out = append(out, h)
			}
			mu.Unlock()
		}(sub)
	}
	wg.Wait()
	if len(out) > 0 {
		opt.Logf("[recursive] %s 递归发现 %d 个深层子域候选", root, len(out))
	}
	return out
}
