package collect

// exposure.go — 常见高危暴露面探测（v6.7.0）：对存活的 Web 资产尝试一组常见
// 未授权/管理入口路径，命中即记录。只做 GET + 特征词判定，不做爆破/利用。
// 默认关闭（exposure_enabled=1 开启）。

import (
	"context"
	"crypto/tls"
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
					hits = append(hits, map[string]string{"path": r.Path, "note": r.Note})
					// v6.10.0：Swagger 命中时解析 API 文档路径清单（cap 30，发现隐藏 API 面）。
					if strings.Contains(r.Path, "swagger") || strings.Contains(r.Path, "api-docs") {
						if paths := fetchSwaggerPaths(ctx, client, host, a.Port, a.Scheme); len(paths) > 0 {
							a.Extra = AppendExtra(a.Extra, "api_paths", paths)
						}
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
