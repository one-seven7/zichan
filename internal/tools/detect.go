// Package tools - detect.go 外部工具真实可用性检测。
// 设置页「检测」按钮 / 工具列表 in_path 字段的后端实现：PATH 探测 + 可执行身份校验，
// 口径与扫描链路（collect 包）保持一致：
//   - subfinder / naabu：`-version` 退出码 0 即视为可用；
//   - httpx：PATH 命中的同名二进制可能是 Python 版 httpx CLI（参数不兼容），
//     须校验 `-version` 输出含 "current version" / "projectdiscovery"；
//   - oneforall：`--help` 退出码 0 且输出含 "target"（OneForAll 本体特征词）。
//
// 探测结果按工具做进程级缓存（含失败结论）：进程启动后 PATH 环境不再变化
// （exec.LookPath 依赖进程环境），缓存安全；程序重启 / 容器重建后自然重新探测。
package tools

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// DetectResult 单个工具的检测结果。
type DetectResult struct {
	Name    string `json:"name"`              // 工具名
	Found   bool   `json:"found"`             // 可用（PATH 命中且身份校验通过）
	Path    string `json:"path,omitempty"`    // 命中的可执行文件路径
	Version string `json:"version,omitempty"` // 自报版本（能解析时）
	Message string `json:"message,omitempty"` // 人类可读的结论 / 未命中原因
}

// detectLock + detectItems PATH 探测结果的进程级缓存。
var (
	detectLock  sync.Mutex
	detectItems = map[string]DetectResult{}
)

// detectCall singleflight: concurrent uncached detections of the same tool share
// one run (previously each concurrent /api/tools request spawned its own
// verification subprocess for the same tool, identical results, pure waste).
type detectCall struct {
	done chan struct{}
	res  DetectResult
}

var (
	detectInflightMu sync.Mutex
	detectInflight   = map[string]*detectCall{}
)

// DetectTool 检测单个工具的真实可用性（优先命中进程级缓存，含失败结论）。
// 未知工具名返回未命中。
func DetectTool(name string) DetectResult {
	detectLock.Lock()
	cached, ok := detectItems[name]
	detectLock.Unlock()
	if ok {
		return cached
	}
	// v6.16.0: singleflight - concurrent uncached detections share one run.
	detectInflightMu.Lock()
	if c, ok := detectInflight[name]; ok {
		detectInflightMu.Unlock()
		<-c.done
		return c.res
	}
	c := &detectCall{done: make(chan struct{})}
	detectInflight[name] = c
	detectInflightMu.Unlock()
	// v6.16.1 fix: leader owns the close - a panic inside detectUncached would
	// otherwise leave done unclosed and every future caller of this name would
	// deadlock on <-c.done.
	done := c.done
	defer func() { close(done); delete(detectInflight, name) }()
	c.res = detectUncached(name)
	detectLock.Lock()
	detectItems[name] = c.res
	detectLock.Unlock()
	return c.res
}

// DetectToolForce 强制绕过缓存重新探测并刷新缓存（v6.6.1：原实现检测端点也命中
// 缓存——工具装好后点「检测」按钮永远返回旧的「未找到」直到重启进程）。
func DetectToolForce(name string) DetectResult {
	r := detectUncached(name)
	detectLock.Lock()
	detectItems[name] = r
	detectLock.Unlock()
	return r
}

// detectUncached 实际执行探测。
func detectUncached(name string) DetectResult {
	var r DetectResult
	switch name {
	case "subfinder", "naabu", "httpx":
		r = detectVersioned(name)
	case "oneforall":
		r = detectOneForAll()
	default:
		r = DetectResult{Name: name, Message: "未知工具"}
	}
	return r
}

// detectVersioned subfinder / naabu / httpx 的通用探测：LookPath + `-version`。
func detectVersioned(name string) DetectResult {
	r := DetectResult{Name: name}
	path, err := exec.LookPath(name)
	if err != nil {
		r.Message = "PATH 中未找到 " + name + "（可在线下载安装，或自行安装到 PATH）"
		return r
	}
	r.Path = path
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "-version").CombinedOutput()
	if err != nil {
		r.Message = "PATH 命中但执行校验失败（二进制可能不兼容）: " + firstLine(out)
		return r
	}
	// httpx 特有：Python 版 httpx CLI 与 projectdiscovery httpx 同名但参数不兼容，
	// 必须校验版本输出身份；非 PD 版本视为不可用（与扫描链路同口径）。
	if name == "httpx" {
		s := strings.ToLower(string(out))
		if !strings.Contains(s, "current version") && !strings.Contains(s, "projectdiscovery") {
			r.Message = "PATH 中的 httpx 不是 projectdiscovery 版本（扫描不会使用），可在设置页指定工具路径"
			return r
		}
	}
	r.Found = true
	r.Version = extractVersion(string(out))
	r.Message = "检测通过"
	return r
}

// detectOneForAll OneForAll 入口探测（容器镜像把 oneforall 包装脚本暴露到 PATH）。
func detectOneForAll() DetectResult {
	r := DetectResult{Name: "oneforall"}
	path := ""
	for _, n := range []string{"oneforall", "oneforall.py"} {
		if p, err := exec.LookPath(n); err == nil {
			path = p
			break
		}
	}
	if path == "" {
		r.Message = "PATH 中未找到 oneforall（可在线下载源码后启用，或自行安装）"
		return r
	}
	r.Path = path
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--help").CombinedOutput()
	if err != nil || !strings.Contains(strings.ToLower(string(out)), "target") {
		r.Message = "PATH 命中但 --help 校验未通过（可能缺 Python 依赖）"
		return r
	}
	r.Found = true
	r.Message = "检测通过"
	return r
}

// extractVersion 从版本输出中提取首个含 version 的行（截断防超长）。
func extractVersion(out string) string {
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" && strings.Contains(strings.ToLower(ln), "version") {
			return truncateStr(ln, 80)
		}
	}
	return ""
}

// firstLine 取输出首行（错误摘要用，截断防超长）。
func firstLine(out []byte) string {
	s := strings.TrimSpace(string(out))
	if s == "" {
		return ""
	}
	return truncateStr(strings.Split(s, "\n")[0], 120)
}

// truncateStr 按 rune 截断并加省略号（避免截断多字节字符产生乱码）。
func truncateStr(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
