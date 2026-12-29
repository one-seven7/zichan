package collect

// exposure.go — 常见高危暴露面探测（v6.7.0）：对存活的 Web 资产尝试一组常见
// 未授权/管理入口路径，命中即记录。只做 GET + 特征词判定，不做爆破/利用。
// 默认关闭（exposure_enabled=1 开启）。

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zichan/internal/model"
)

type exposureRule struct {
	Path   string
	Marker string
	Note   string
}

// 特征词刻意收敛，宁漏勿误报。
var exposurePaths = []exposureRule{
	{"/actuator", "_links", "Spring Boot Actuator"},
	{"/actuator/env", "propertySources", "Actuator env 配置泄露"},
	{"/druid/index.html", "druid stat", "Druid 监控未授权"},
	{"/nacos/", "nacos", "Nacos 控制台"},
	{"/.git/HEAD", "ref:", ".git 目录暴露"},
	{"/.env", "app_", ".env 配置泄露"},
	{"/.env", "db_", ".env 配置泄露"},
	{"/swagger-ui.html", "swagger", "Swagger API 文档"},
	{"/swagger/index.html", "swagger", "Swagger API 文档"},
	{"/server-status", "serverversion", "Apache server-status"},
	{"/phpinfo.php", "phpinfo()", "phpinfo 页面"},
	{"/manager/html", "tomcat web application manager", "Tomcat Manager"},
	{"/jmx-console/", "jboss", "JBoss JMX 控制台"},
	{"/console/login/LoginForm.jsp", "weblogic", "WebLogic 控制台"},
	{"/debug/pprof", "types of profiles", "Go pprof 调试接口"},
	{"/api/v1/pods", "podlist", "K8s API 未授权"},
}

// ExposureEnabled 读取开关（设置 exposure_enabled=1）。
func ExposureEnabled(opt Options) bool {
	return opt.Tools["exposure_enabled"] == "1"
}

// ApplyExposureScan 对存活 Web 资产做暴露面探测（与 ApplySensitiveScan 同模式）。
// 命中写入 a.Exposure（JSON 数组 [{path,note}]）。仅对有 scheme 且存活（StatusCode>0）的资产执行。
func ApplyExposureScan(ctx context.Context, assets []*model.Asset, opt Options) {
	var targets []*model.Asset
	for _, a := range assets {
		if a.Scheme != "" && a.StatusCode > 0 {
			targets = append(targets, a)
		}
	}
	if len(targets) == 0 {
		return
	}
	timeout := opt.HTTPTimeout
	if timeout <= 0 || timeout > 5*time.Second {
		timeout = 5 * time.Second
	}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
			ResponseHeaderTimeout: timeout,
		},
	}
	// v6.17.0: settings-driven extra path dictionary (path_dict) - loaded once,
	// probed after the builtin rules with a conservative baseline comparison.
	dictRules := loadPathDict(opt)
	// v6.18.0: 外置规则库（data/rules/exposure.json）——文件缺失回退内置 Go 规则，
	// 存在则在内置规则之后追加探测；每次扫描重新加载（保存即生效）。
	extRules := LoadExposureRules(opt.RulesPath, opt)
	sem := make(chan struct{}, maxInt(1, opt.HTTPConcurrency))
	var wg sync.WaitGroup
	for _, a := range targets {
		a := a
		wg.Add(1)
		sem <- struct{}{}
		go func(a *model.Asset) {
			defer wg.Done()
			defer func() { <-sem }()
			var hits []map[string]string
			host := a.Host
			if host == "" {
				host = a.IP
			}
			if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
				host = "[" + host + "]"
			}
			for _, r := range exposurePaths {
				select {
				case <-ctx.Done():
					if len(hits) > 0 && a.Exposure == "" {
						if b, e := json.Marshal(hits); e == nil {
							a.Exposure = string(b)
						}
					}
					return
				default:
				}
				u := a.Scheme + "://" + host + ":" + strconv.Itoa(a.Port) + r.Path
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
				if err != nil {
					continue
				}
				req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; zichan/1.0)")
				resp, err := client.Do(req)
				if err != nil {
					continue
				}
				body, rerr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
				_ = resp.Body.Close()
				if rerr != nil {
					continue
				}
				if resp.StatusCode == http.StatusOK && strings.Contains(strings.ToLower(string(body)), r.Marker) {
					hits = append(hits, map[string]string{"path": r.Path, "note": r.Note, "rule": r.Note, "risk": "high"})
					// v6.10.0：Swagger 命中时解析 API 文档路径清单（cap 30，发现隐藏 API 面）。
					if strings.Contains(r.Path, "swagger") || strings.Contains(r.Path, "api-docs") {
						if paths := fetchSwaggerPaths(ctx, client, host, a.Port, a.Scheme); len(paths) > 0 {
							a.Extra = AppendExtra(a.Extra, "api_paths", paths)
						}
					}
				}
			}
			// v6.18.0: 外置规则库探测（在内置规则之后、字典之前）——多断言
			// （状态码/正文/响应头），403/404 硬排除；命中带 rule/risk 供展示。
			for _, er := range extRules {
				for _, p := range er.Paths {
					select {
					case <-ctx.Done():
						if len(hits) > 0 && a.Exposure == "" {
							if b, e := json.Marshal(hits); e == nil {
								a.Exposure = string(b)
							}
						}
						return
					default:
					}
					u := a.Scheme + "://" + host + ":" + strconv.Itoa(a.Port) + p
					st, body, ok := httpProbeMethod(ctx, client, u, er.Method)
					if !ok {
						continue
					}
					if extRuleHit(er, st, body, nil) {
						hits = append(hits, map[string]string{"path": p, "note": er.ruleName(), "rule": er.ruleName(), "risk": er.Risk})
					}
					if strings.Contains(p, "swagger") || strings.Contains(p, "api-docs") {
						if paths := fetchSwaggerPaths(ctx, client, host, a.Port, a.Scheme); len(paths) > 0 {
							a.Extra = AppendExtra(a.Extra, "api_paths", paths)
						}
					}
				}
			}
			// v6.17.0: probe the settings-driven dictionary after builtin rules.
			// Baseline: one random path per asset - a dict path counts as a hit only
			// when the baseline is 4xx/5xx and the path returns 200 (or both 200 but
			// body length differs >20%). Conservative by design.
			if len(dictRules) > 0 {
				var baseSt, baseLen int
				var baseOK bool
				b := make([]byte, 4)
				if _, e := rand.Read(b); e == nil {
					bu := a.Scheme + "://" + host + ":" + strconv.Itoa(a.Port) + "/" + hex.EncodeToString(b)
					bs, bb, bok := httpProbe(ctx, client, bu)
					baseSt, baseLen, baseOK = bs, len(bb), bok
				}
				for _, dr := range dictRules {
					select {
					case <-ctx.Done():
						if len(hits) > 0 && a.Exposure == "" {
							if bb, e := json.Marshal(hits); e == nil {
								a.Exposure = string(bb)
							}
						}
						return
					default:
					}
					u := a.Scheme + "://" + host + ":" + strconv.Itoa(a.Port) + dr.Path
					st, body, ok := httpProbe(ctx, client, u)
					if !ok {
						continue
					}
					hit := false
					if dr.Marker != "" {
						hit = st == http.StatusOK && strings.Contains(strings.ToLower(string(body)), strings.ToLower(dr.Marker))
					} else if baseOK {
						baseSt0, baseLen0 := baseSt, baseLen
						if baseSt0 >= 400 && st == http.StatusOK {
							hit = true
						} else if baseSt0 == http.StatusOK && st == http.StatusOK && baseLen0 > 0 {
							d := baseLen0 - len(body)
							if d < 0 {
								d = -d
							}
							hit = d > baseLen0/5
						}
					}
					if hit {
						hits = append(hits, map[string]string{"path": dr.Path, "note": dr.Note})
					}
				}
			}
			if len(hits) > 0 {
				if b, e := json.Marshal(hits); e == nil {
					a.Exposure = string(b)
				}
			}
		}(a)
	}
	wg.Wait()
}
// fetchSwaggerPaths 命中 Swagger 后解析 API 文档路径清单（v6.10.0）。
// 依次尝试常见文档位置（/v2/swagger.json、/swagger.json、/v3/api-docs），
// 解析 OpenAPI 的 paths 键（v2/v3 同构），返回前 30 条。
func fetchSwaggerPaths(ctx context.Context, client *http.Client, host string, port int, scheme string) []string {
	base := scheme + "://" + host + ":" + strconv.Itoa(port)
	for _, p := range []string{"/v2/swagger.json", "/swagger.json", "/v3/api-docs"} {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+p, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; zichan/1.0)")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		var spec struct {
			Paths map[string]any `json:"paths"`
		}
		if json.Unmarshal(b, &spec) != nil || len(spec.Paths) == 0 {
			continue
		}
		out := make([]string, 0, len(spec.Paths))
		for k := range spec.Paths {
			out = append(out, k)
			if len(out) >= 30 {
				break
			}
		}
		sort.Strings(out)
		return out
	}
	return nil
}

// httpProbe 单次 GET：返回 (状态码, body, ok)（v6.17.0 路径字典探测用）。
func httpProbe(ctx context.Context, client *http.Client, u string) (int, []byte, bool) {
	return httpProbeMethod(ctx, client, u, http.MethodGet)
}

// httpProbeMethod 单次请求（方法可配，v6.18.0 外置规库用）。
func httpProbeMethod(ctx context.Context, client *http.Client, u, method string) (int, []byte, bool) {
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return 0, nil, false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; zichan/1.0)")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, false
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()
	if rerr != nil {
		return 0, nil, false
	}
	return resp.StatusCode, body, true
}

// loadPathDict 解析设置 path_dict（逗号/换行/分号分隔）为附加探测规则
// （v6.17.0）。条目形态："/admin"（无特征词：用随机路径基线对比判定）或
// "/admin::Keyword"（body 包含 Keyword 即命中）。最多 50 条；# 开头为注释。
func loadPathDict(opt Options) []exposureRule {
	raw := opt.Tools["path_dict"]
	if raw == "" {
		return nil
	}
	split := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';' || r == '\t'
	})
	out := make([]exposureRule, 0, len(split))
	for _, ent := range split {
		ent = strings.TrimSpace(ent)
		if ent == "" || strings.HasPrefix(ent, "#") {
			continue
		}
		path, marker := ent, ""
		if i := strings.Index(ent, "::"); i >= 0 {
			path, marker = ent[:i], ent[i+2:]
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		if path == "/" {
			continue
		}
		out = append(out, exposureRule{Path: path, Marker: marker, Note: "自定义路径探测命中（字典）"})
		if len(out) >= 50 {
			break
		}
	}
	return out
}
