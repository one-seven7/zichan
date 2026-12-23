// takeover.go —— 子域名接管检测（v6.17.0）。
// 主机 CNAME 指向已知可接管服务（github.io/herokuapp/cloudfront/S3/azure 等）
// 且访问返回该服务的悬空页特征 → 判定「疑似子域名接管」。
// 命中以 Exposure 通道落地（[{path,note}] JSON，与高危暴露面同一事件/报告/前端链路）。
// 指纹刻意保守：CNAME 后缀 + 页面特征双重命中才判定，宁漏勿误报。

package collect

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"zichan/internal/model"
)

// takeoverSig 单条接管指纹：CNAME 后缀 + 悬空页特征（body 包含或状态码精确）。
type takeoverSig struct {
	Suffix string // CNAME 目标后缀（如 "github.io"）
	Status int    // 期望状态码（0 = 不校验状态码，仅按 body 特征）
	Needle string // 页面特征词（body 包含即命中）
	Service string // 服务名（展示用）
}

// takeoverSigs 已知可接管服务指纹（can-i-take-over-xyz 口径的保守子集）。
var takeoverSigs = []takeoverSig{
	{Suffix: "github.io", Status: 404, Needle: "There isn't a GitHub Pages site here", Service: "GitHub Pages"},
	{Suffix: "herokuapp.com", Status: 0, Needle: "No such app", Service: "Heroku"},
	{Suffix: "cloudfront.net", Status: 0, Needle: "ERROR: The request could not be satisfied", Service: "CloudFront"},
	{Suffix: "s3.amazonaws.com", Status: 0, Needle: "NoSuchBucket", Service: "AWS S3"},
	{Suffix: "amazonaws.com", Status: 0, Needle: "The specified bucket does not exist", Service: "AWS S3"},
	{Suffix: "azurewebsites.net", Status: 404, Needle: "404 Web Site not found", Service: "Azure Web Apps"},
	{Suffix: "cloudapp.azure.com", Status: 0, Needle: "404 Web Site not found", Service: "Azure Web Apps"},
	{Suffix: "shopify.com", Status: 404, Needle: "Sorry, this shop is currently unavailable", Service: "Shopify"},
	{Suffix: "fastly.net", Status: 0, Needle: "Fastly error: unknown domain", Service: "Fastly"},
	{Suffix: "pantheonsite.io", Status: 0, Needle: "The gods are wise, but do not know of the site which you seek", Service: "Pantheon"},
	{Suffix: "tumblr.com", Status: 0, Needle: "Whatever you were looking for doesn't currently exist at this address", Service: "Tumblr"},
	{Suffix: "wordpress.com", Status: 0, Needle: "Do you want to register", Service: "WordPress.com"},
	{Suffix: "surge.sh", Status: 404, Needle: "project not found", Service: "Surge"},
	{Suffix: "bitbucket.io", Status: 404, Needle: "Repository not found", Service: "Bitbucket"},
	{Suffix: "netlify.app", Status: 404, Needle: "Not Found - Request ID", Service: "Netlify"},
	{Suffix: "readthedocs.io", Status: 404, Needle: "unknown domain", Service: "Read the Docs"},
}

// TakeoverCheck 检测主机是否疑似子域名接管。返回 (服务名, CNAME, true=命中)。
// 无 CNAME / CNAME 不匹配任何指纹 / 页面特征不命中 → ok=false。
// 总预算：CNAME 解析 + 一轮 HTTP（http→https 各 ≤6s），ctx 可中断。
func TakeoverCheck(ctx context.Context, host string) (string, string, bool) {
	cname := LookupCNAME(ctx, host)
	if cname == "" || strings.EqualFold(strings.TrimSuffix(cname, "."), strings.TrimSuffix(host, ".")) {
		return "", "", false
	}
	lc := strings.ToLower(cname)
	for _, sig := range takeoverSigs {
		if !strings.HasSuffix(lc, sig.Suffix) {
			continue
		}
		body, status := takeoverFetch(ctx, host)
		if body == "" {
			return "", "", false
		}
		if sig.Status != 0 && status != sig.Status {
			continue
		}
		if strings.Contains(body, sig.Needle) {
			return sig.Service, cname, true
		}
		return "", "", false // 后缀命中但页面特征不命中：正常使用中，不误报
	}
	return "", "", false
}

// takeoverFetch 取主机首页响应（http 失败再试 https），body 上限 64KB。
func takeoverFetch(ctx context.Context, host string) (string, int) {
	for _, scheme := range []string{"http", "https"} {
		if ctx.Err() != nil {
			return "", 0
		}
		actx, cancel := context.WithTimeout(ctx, 6*time.Second)
		req, err := http.NewRequestWithContext(actx, http.MethodGet, scheme+"://"+host+"/", nil)
		if err == nil {
			req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; zichan/1.0)")
			resp, err := probeSharedClient.Do(req)
			if err == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
				_ = resp.Body.Close()
				cancel()
				return string(body), resp.StatusCode
			}
		}
		cancel()
	}
	return "", 0
}

// TakeoverExposureJSON 生成接管命中的 Exposure 追加片段（与高危暴露面同格式）。
func TakeoverExposureJSON(service, cname string) string {
	b, _ := json.Marshal([]map[string]string{{
		"path": "CNAME: " + cname,
		"note": "疑似子域名接管（" + service + "）",
	}})
	return string(b)
}

// ApplyTakeoverScan 对目标资产的域名候选做接管检测（v6.17.0）。
// 候选 = 资产去重 Host（最多 120 个，保留原顺序）；10 并发；相位总预算 90s；ctx 可中断。
// 命中追加到资产 Exposure（与高危暴露面同格式、同事件/报告/前端链路）。
func ApplyTakeoverScan(ctx context.Context, assets []*model.Asset, opt Options) {
	hosts := make([]string, 0, 64)
	seen := map[string]bool{}
	for _, a := range assets {
		if a.Host == "" || a.Root == "" || seen[a.Host] {
			continue // 纯端口行与无归属行不参与
		}
		if strings.Contains(a.Exposure, "疑似子域名接管") {
			seen[a.Host] = true
			continue // 已标记过的主机不重复检测
		}
		seen[a.Host] = true
		hosts = append(hosts, a.Host)
	}
	if len(hosts) == 0 {
		return
	}
	if len(hosts) > 120 {
		hosts = hosts[:120]
	}
	tctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	type hit struct {
		service, cname string
	}
	var mu sync.Mutex
	hits := map[string]hit{}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)
	for _, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(h string) {
			defer wg.Done()
			defer func() { <-sem }()
			svc, cname, ok := TakeoverCheck(tctx, h)
			if ok {
				mu.Lock()
				hits[h] = hit{service: svc, cname: cname}
				mu.Unlock()
			}
		}(h)
	}
	wg.Wait()
	if len(hits) == 0 {
		return
	}
	for h, hv := range hits {
		for _, a := range assets {
			if a.Host == h {
				frag := TakeoverExposureJSON(hv.service, hv.cname)
				if a.Exposure == "" {
					a.Exposure = frag
				} else {
					a.Exposure = mergeExposureJSON(a.Exposure, frag)
				}
			}
		}
	}
}

// mergeExposureJSON 合并两段 Exposure JSON 数组（保留两侧条目；
// 任一侧解析失败则退回另一侧）。
func mergeExposureJSON(base, frag string) string {
	var baseArr, fragArr []map[string]string
	if base != "" {
		if err := json.Unmarshal([]byte(base), &baseArr); err != nil {
			return frag
		}
	}
	if frag != "" {
		if err := json.Unmarshal([]byte(frag), &fragArr); err != nil {
			return base
		}
	}
	out := append(baseArr, fragArr...)
	b, err := json.Marshal(out)
	if err != nil {
		return base
	}
	return string(b)
}
