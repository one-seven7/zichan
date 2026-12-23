// Package tools 实现外部工具（subfinder/naabu/httpx/OneForAll）的
// 在线下载、解压安装与任务状态管理，供设置页「外部工具管理」使用。
// 下载源为 GitHub Release 官方包（先解析最新版本资产地址再下载），直连失败自动尝试镜像加速前缀；
// 安装成功后由调用方（web 层）负责把路径写入 settings 表完成「启用」。
package tools

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zichan/internal/notify"
)

// goPlatform 当前平台的资产平台段（GOOS_GOARCH，如 windows_amd64 / linux_amd64），
// 用于按运行平台挑选官方 Release 包（Windows 下 .exe / Linux 下无扩展名二进制），
// 保证容器（Linux）里在线下载安装的工具可直接执行。
var goPlatform = runtime.GOOS + "_" + runtime.GOARCH

// exeExt 当前平台可执行文件名（Windows 为 subfinder.exe，Linux 为 subfinder）。
var exeExt = func() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}()

// Kind 安装包类型。
const (
	KindExe    = "exe"    // Release zip 内含单个可执行文件（Windows 为 .exe，类 Unix 为无扩展名二进制）
	KindPython = "python" // 源码 zip，需 Python 运行（OneForAll）
)

// Spec 单个外部工具的下载规格。
type Spec struct {
	Name    string   // 设置键后缀 / 任务标识（subfinder / naabu / httpx / oneforall）
	Label   string   // 前端显示名
	Kind    string   // KindExe / KindPython
	Repo    string   // GitHub 仓库（owner/name）；非空时先解析最新 Release 资产地址
	AssetRE string   // 最新版资产名匹配正则（%s 为 goPlatform，如 windows_amd64 / linux_amd64）
	URLs    []string // 静态下载地址兜底（直连优先，镜像兜底）
	Entry   string   // 期望产物：exe 文件名 / python 入口文件名
	Note    string   // 安装提示（如 Windows 依赖）
}

// mirrorPrefixes GitHub 直连失败时依次尝试的镜像前缀。
var mirrorPrefixes = []string{
	"https://ghfast.top/",
	"https://gh-proxy.com/",
}

// Catalog 内置可下载工具目录。资产命名与兜底地址按运行平台展开（%s = GOOS_GOARCH）：
// Windows 下载 *_windows_amd64.zip（产物 .exe），Linux/容器下载 *_linux_amd64.zip（产物无扩展名二进制）。
var Catalog = []Spec{
	{
		Name:    "subfinder",
		Label:   "subfinder 子域名枚举",
		Kind:    KindExe,
		Repo:    "projectdiscovery/subfinder",
		AssetRE: `(?i)^subfinder_.+_%s\.zip$`,
		URLs: []string{
			// 已知好版本兜底：GitHub 解析失败（网络抖动）时仍能拼版本化地址走镜像；
			// 动态解析正常时优先用解析结果，此地址仅作候选，发版后需手动更新
			"https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_%s.zip",
			// 旧式无版本地址最后兜底（新版 Release 已 404，官方若恢复命名则自动生效）
			"https://github.com/projectdiscovery/subfinder/releases/latest/download/subfinder_%s.zip",
		},
		Entry: "subfinder" + exeExt,
	},
	{
		Name:    "naabu",
		Label:   "naabu 端口扫描",
		Kind:    KindExe,
		Repo:    "projectdiscovery/naabu",
		AssetRE: `(?i)^naabu_.+_%s\.zip$`,
		URLs: []string{
			"https://github.com/projectdiscovery/naabu/releases/download/v2.8.0/naabu_2.8.0_%s.zip",
			"https://github.com/projectdiscovery/naabu/releases/latest/download/naabu_%s.zip",
		},
		Entry: "naabu" + exeExt,
		Note:  "Windows 下部分扫描模式需要 Npcap，缺失时 naabu 会自动降级；Linux 容器部署需 NET_RAW/NET_ADMIN 能力（见 README Docker 章节）",
	},
	{
		Name:    "httpx",
		Label:   "httpx HTTP 探测（projectdiscovery）",
		Kind:    KindExe,
		Repo:    "projectdiscovery/httpx",
		AssetRE: `(?i)^httpx_.+_%s\.zip$`,
		URLs: []string{
			"https://github.com/projectdiscovery/httpx/releases/download/v1.13.1/httpx_1.13.1_%s.zip",
			"https://github.com/projectdiscovery/httpx/releases/latest/download/httpx_%s.zip",
		},
		Entry: "httpx" + exeExt,
	},
	{
		Name:  "oneforall",
		Label: "OneForAll 子域收集（Python 源码）",
		Kind:  KindPython,
		URLs: []string{
			"https://github.com/shmilylty/OneForAll/archive/refs/heads/master.zip",
		},
		Entry: "oneforall.py",
		Note:  "需本机已安装 Python3（容器镜像已内置），启用后首次使用建议先 pip install -r requirements.txt",
	},
}

func init() {
	// 展开资产名正则与兜底地址中的平台占位符。
	for i := range Catalog {
		s := &Catalog[i]
		if s.AssetRE != "" {
			s.AssetRE = fmt.Sprintf(s.AssetRE, goPlatform)
		}
		for j := range s.URLs {
			s.URLs[j] = fmt.Sprintf(s.URLs[j], goPlatform)
		}
	}
}

// GetSpec 按名取下载规格。
func GetSpec(name string) (Spec, bool) {
	for _, s := range Catalog {
		if s.Name == name {
			return s, true
		}
	}
	return Spec{}, false
}

// Job 一次下载任务的运行状态。
type Job struct {
	Tool      string    `json:"tool"`
	State     string    `json:"state"`   // running / done / error
	Message   string    `json:"message"` // 人读状态（含进度）
	Error     string    `json:"error,omitempty"`
	Progress  int64     `json:"progress"` // 已下载字节
	Total     int64     `json:"total"`    // 总字节（HTTP 未给出时为 0）
	StartedAt time.Time `json:"started_at"`
	DoneAt    time.Time `json:"done_at,omitempty"`
}

// Manager 下载管理器：同一工具同时只允许一个下载任务。
type Manager struct {
	mu   sync.Mutex
	jobs map[string]*Job
	dir  string // 安装目录（一般是 <数据目录>/tools）
}

// NewManager 构造下载管理器并确保安装目录存在（目录统一转绝对路径，
// 保证「启用」写入 settings 的产物路径在任何工作目录下都可解析）。
func NewManager(dir string) (*Manager, error) {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("创建工具目录失败: %w", err)
	}
	return &Manager{jobs: map[string]*Job{}, dir: dir}, nil
}

// Dir 返回安装目录绝对路径。
func (m *Manager) Dir() string { return m.dir }

// InstalledPath 返回该工具在本目录下的产物路径（存在才返回）。
func (m *Manager) InstalledPath(spec Spec) string {
	if spec.Kind == KindPython {
		p := filepath.Join(m.dir, "OneForAll-master", spec.Entry)
		if fileExists(p) {
			return p
		}
		return ""
	}
	p := filepath.Join(m.dir, spec.Entry)
	if fileExists(p) {
		return p
	}
	return ""
}


// Start 启动一个下载任务；重复启动返回错误。
func (m *Manager) Start(name string) error {
	spec, ok := GetSpec(name)
	if !ok {
		return fmt.Errorf("未知工具: %s", name)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if j, ok := m.jobs[name]; ok && j.State == "running" {
		return fmt.Errorf("%s 正在下载中", spec.Label)
	}
	job := &Job{Tool: name, State: "running", Message: "准备下载…", StartedAt: time.Now()}
	m.jobs[name] = job
	// 同步到实时进度浮窗，方便用户在任意页面观察下载状态。
	notify.Publish(notify.KindLog, "", "[tools] 开始下载 "+spec.Label)
	go func() {
		path, err := m.download(spec, job)
		m.mu.Lock()
		job.DoneAt = time.Now()
		if err != nil {
			job.State = "error"
			job.Error = err.Error()
			job.Message = "下载失败"
			m.mu.Unlock()
			notify.Publish(notify.KindLog, "", "[tools] "+spec.Label+" 下载失败: "+err.Error())
			return
		}
		job.State = "done"
		job.Message = "安装完成: " + path
		m.mu.Unlock()
		notify.Publish(notify.KindLog, "", "[tools] "+spec.Label+" 安装完成: "+path)
	}()
	return nil
}

// Snapshot 返回全部任务状态副本（无任务的工具不出现在结果里）。
func (m *Manager) Snapshot() map[string]Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]Job{}
	for k, v := range m.jobs {
		out[k] = *v
	}
	return out
}

// progressWriter 下载进度回写。
type progressWriter struct {
	job *Job
	mu  *sync.Mutex
}

func (w progressWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.job.Progress += int64(len(p))
	pct := ""
	if w.job.Total > 0 {
		pct = fmt.Sprintf(" %.0f%%", float64(w.job.Progress)/float64(w.job.Total)*100)
	}
	w.job.Message = "下载中… " + byteCount(w.job.Progress) + pct
	w.mu.Unlock()
	return len(p), nil
}

// download 依次尝试各下载地址：先解析最新 Release 资产地址（重定向 trick +
// GitHub API 双路，直连 + 镜像），再退回静态兜底地址（直连 + 镜像）。
func (m *Manager) download(spec Spec, job *Job) (string, error) {
	var urls []string
	resolvedOK := false
	if spec.Repo != "" {
		resolved := latestTagURL(spec)
		if resolved == "" {
			resolved = latestAssetURL(spec)
		}
		if resolved != "" {
			resolvedOK = true
			urls = append(urls, resolved)
			for _, p := range mirrorPrefixes {
				urls = append(urls, p+resolved)
			}
		}
	}
	urls = append(urls, spec.URLs...)
	for _, p := range mirrorPrefixes {
		for _, u := range spec.URLs {
			urls = append(urls, p+u)
		}
	}
	var lastErr error
	for _, u := range urls {
		path, err := m.tryDownload(spec, job, u)
		if err == nil {
			return path, nil
		}
		lastErr = err
		m.mu.Lock()
		job.Message = "源尝试失败(" + u + "): " + err.Error()
		m.mu.Unlock()
	}
	hint := ""
	if spec.Repo != "" && !resolvedOK {
		hint = "（GitHub 最新版解析失败，静态兜底地址也已尝试）"
	}
	return "", fmt.Errorf("全部下载源失败%s，最后错误: %w", hint, lastErr)
}

// latestTagURL 通过 releases/latest 的 302 重定向解析最新 tag，
// 按 projectdiscovery 命名惯例拼出 <tool>_<版本>_<GOOS>_<GOARCH>.zip 资产地址。
// 关键点：**不跟随重定向**直接读 Location 头（302 秒回）——若跟随到
// /releases/tag/<tag> HTML 页面，国内网络常 20s 超时（实测踩坑）。
// 不依赖 api.github.com（限流更宽松）；任一步失败返回空串。
func latestTagURL(spec Spec) string {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://github.com/"+spec.Repo+"/releases/latest", nil)
	if err != nil {
		return ""
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // 不跟随重定向，读 Location 即返回
	}}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return ""
	}
	// Location 形如 /<repo>/releases/tag/v2.17.0（也可能为完整 URL，统一截 marker 之后）
	const marker = "/releases/tag/"
	loc := resp.Header.Get("Location")
	i := strings.LastIndex(loc, marker)
	if i < 0 {
		return ""
	}
	tag := loc[i+len(marker):]
	if tag == "" || strings.Contains(tag, "/") || strings.Contains(tag, "?") {
		return ""
	}
	ver := strings.TrimPrefix(tag, "v")
	asset := fmt.Sprintf("%s_%s_%s.zip", spec.Name, ver, goPlatform)
	return "https://github.com/" + spec.Repo + "/releases/download/" + tag + "/" + asset
}

// latestAssetURL 调 GitHub API 取最新 Release 中匹配 AssetRE 的资产直链，
// 作为重定向 trick 的备用解析路径；任一步失败（网络受限 / 限流 / 无匹配）返回空串。
func latestAssetURL(spec Spec) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.github.com/repos/"+spec.Repo+"/releases/latest", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var rel struct {
		TagName string `json:"tag_name"`
		Assets  []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rel); err != nil {
		return ""
	}
	re, err := regexp.Compile(spec.AssetRE)
	if err != nil {
		return ""
	}
	for _, a := range rel.Assets {
		if a.BrowserDownloadURL != "" && re.MatchString(a.Name) {
			return a.BrowserDownloadURL
		}
	}
	return ""
}

// tryDownload 单地址下载 + 解压安装。带两级看门狗：
// 单源总预算 3 分钟 + 40 秒无字节停滞即切断当前源、换下一个下载源，
// 避免半死连接（实测 17KB/s 涓流爬到 85%）拖满总超时把整个任务卡死。
func (m *Manager) tryDownload(spec Spec, job *Job, u string) (string, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const (
		sourceBudget = 3 * time.Minute
		stallLimit   = 40 * time.Second
	)
	var (
		start      = time.Now()
		lastData   = time.Now().UnixNano() // atomic：最近一次读到字节的 unix nano
		watchMu    sync.Mutex
		stopReason string
	)
	go func() {
		tk := time.NewTicker(2 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				reason := ""
				if idle := time.Since(time.Unix(0, atomic.LoadInt64(&lastData))); idle > stallLimit {
					reason = fmt.Sprintf("停滞 %.0f 秒无数据", idle.Seconds())
				} else if time.Since(start) > sourceBudget {
					reason = fmt.Sprintf("单源超过 %.0f 分钟未完成", sourceBudget.Minutes())
				}
				if reason != "" {
					watchMu.Lock()
					stopReason = reason
					watchMu.Unlock()
					cancel()
					return
				}
			}
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		watchMu.Lock()
		r := stopReason
		watchMu.Unlock()
		if r != "" {
			return "", fmt.Errorf("%s（看门狗切断）", r)
		}
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	m.mu.Lock()
	job.Total = resp.ContentLength
	job.Progress = 0 // 按当前源重置，避免多源累计导致百分比错乱
	m.mu.Unlock()
	tmp, err := os.CreateTemp("", "zichan-dl-*.zip")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	// watchdogReader 每读到数据就刷新 lastData，供停滞看门狗判断。
	size, err := io.Copy(tmp, io.TeeReader(watchdogReader{r: resp.Body, last: &lastData},
		progressWriter{job: job, mu: &m.mu}))
	closeErr := tmp.Close()
	if err != nil {
		watchMu.Lock()
		r := stopReason
		watchMu.Unlock()
		if r != "" {
			return "", fmt.Errorf("下载中断: %s（已下载 %s）", r, byteCount(size))
		}
		return "", fmt.Errorf("下载中断: %w", err)
	}
	if closeErr != nil {
		return "", closeErr
	}
	if size == 0 {
		return "", fmt.Errorf("下载内容为空")
	}
	m.mu.Lock()
	job.Message = "解压安装…"
	m.mu.Unlock()
	if spec.Kind == KindPython {
		return m.extractPython(spec, tmp.Name())
	}
	return m.extractExe(spec, tmp.Name())
}

// watchdogReader 包装响应体，记录最近一次读到数据的时间（原子写）。
type watchdogReader struct {
	r    io.Reader
	last *int64
}

func (w watchdogReader) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	if n > 0 {
		atomic.StoreInt64(w.last, time.Now().UnixNano())
	}
	return n, err
}

// extractExe 从 zip 中提取目标可执行文件到安装目录：
// Windows 按 subfinder.exe 等名字匹配；类 Unix 产物无扩展名（subfinder/naabu/httpx），
// 同时兜底匹配 zip 内唯一可执行文件，并补执行位保证可直接运行。
func (m *Manager) extractExe(spec Spec, zipPath string) (string, error) {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", fmt.Errorf("解压失败: %w", err)
	}
	defer r.Close()
	dst := filepath.Join(m.dir, spec.Entry)
	isExe := func(name string) bool {
		if runtime.GOOS == "windows" {
			return strings.EqualFold(filepath.Base(name), spec.Entry)
		}
		return filepath.Base(name) == spec.Entry
	}
	found := false
	for _, f := range r.File {
		if f.FileInfo().IsDir() || !isExe(f.Name) {
			continue
		}
		if err := copyZipEntry(f, dst); err != nil {
			return "", err
		}
		found = true
		break
	}
	if !found {
		// 兜底：zip 内只有一个可执行文件时直接采用（官方改包名也能装）。
		var only *zip.File
		for _, f := range r.File {
			if f.FileInfo().IsDir() || strings.HasSuffix(strings.ToLower(f.Name), ".txt") ||
				strings.HasSuffix(strings.ToLower(f.Name), ".md") ||
				// v6.16.0 fix: ".LICENSE" can never match a lowercased name; also
				// treat a bare LICENSE (no extension) as a non-candidate.
				strings.HasSuffix(strings.ToLower(f.Name), ".license") ||
				strings.EqualFold(f.Name, "LICENSE") {
				continue
			}
			if only != nil {
				return "", fmt.Errorf("压缩包内未找到 %s 且存在多个候选文件", spec.Entry)
			}
			only = f
		}
		if only == nil {
			return "", fmt.Errorf("压缩包内未找到 %s", spec.Entry)
		}
		if err := copyZipEntry(only, dst); err != nil {
			return "", err
		}
		found = true
	}
	if runtime.GOOS != "windows" {
		// 类 Unix：补执行位，否则「启用」后扫描调用会 permission denied。
		if fi, e := os.Stat(dst); e == nil {
			_ = os.Chmod(dst, fi.Mode()|0o111)
		}
	}
	return dst, nil
}

// extractPython 解压整个源码包到安装目录（保留 OneForAll-master 顶层目录）。
func (m *Manager) extractPython(spec Spec, zipPath string) (string, error) {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", fmt.Errorf("解压失败: %w", err)
	}
	defer r.Close()
	for _, f := range r.File {
		name := filepath.Clean(f.Name)
		if strings.HasPrefix(name, "..") || filepath.IsAbs(name) {
			continue // 防 zip slip
		}
		dst := filepath.Join(m.dir, name)
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return "", err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return "", err
		}
		if err := copyZipEntry(f, dst); err != nil {
			return "", err
		}
	}
	path := m.InstalledPath(spec)
	if path == "" {
		return "", fmt.Errorf("解压完成但未找到 %s", spec.Entry)
	}
	return path, nil
}

// copyZipEntry 拷贝单个 zip 条目到目标路径。
// v6.6.1：改为「先写临时文件再改名」的原子覆盖——原先直写最终路径（O_TRUNC），
// 对已安装工具重复「下载安装」时若拷贝中途失败（磁盘满/CRC 错/进程被杀），
// 旧二进制已被截断销毁，之前可用的版本永久丢失。
func copyZipEntry(f *zip.File, dst string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	tmp := dst + ".zc-tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, rc)
	if closeErr := out.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		_ = os.Remove(tmp)
		return copyErr
	}
	return os.Rename(tmp, dst)
}

// fileExists 路径存在且为普通文件。
func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

// byteCount 字节数人读格式。
func byteCount(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1fMB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1fKB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%dB", n)
	}
}
