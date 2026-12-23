// Package update 实现程序自身的在线更新：检查 GitHub 最新 Release，
// 后台下载更新包并热替换本机可执行文件（Windows 允许改名运行中的 exe，
// 旧文件改名 .old 备份、新文件就位，重启程序即完成升级）。
// 下载链路与 tools 包同策略：先解析最新版本资产地址，直连失败自动尝试镜像前缀，
// 下载过程带停滞 + 总预算两级看门狗，避免半死连接卡死任务。
//
// TODO(发布前必改)：下方 Repo 常量改为你的 GitHub 仓库（owner/repo）。
// Release 资产命名约定：zichan_<版本>_<GOOS>_<GOARCH>.zip（如 Windows 为
// zichan_6.4.0_windows_amd64.zip、Linux 容器为 zichan_6.4.0_linux_amd64.zip），
// 版本段不带 v 前缀——releases/latest 302 兜底路径按 tag 去 v 拼名，带 v 会 404。
// 程序按自身运行平台（runtime.GOOS/GOARCH）选择匹配的更新包，避免跨平台误换二进制。
// 构建时可用
// -ldflags "-X zichan/internal/update.Version=vX.Y.Z" 覆盖默认版本号。
package update

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zichan/internal/notify"
)

// Version 当前程序版本（发版时同步修改，或构建时用 ldflags 覆盖）。
var Version = "v6.17.0"

// Repo 更新源 GitHub 仓库（owner/repo）。
// TODO: 上传 GitHub 后改成真实仓库地址，更新功能才能生效。
const Repo = "one-seven7/zichan"

// mirrorPrefixes GitHub 直连失败时依次尝试的镜像加速前缀（与 tools 包同策略）。
var mirrorPrefixes = []string{
	"https://ghfast.top/",
	"https://gh-proxy.com/",
}

// goPlatform 当前运行平台的资产平台段（GOOS_GOARCH，如 windows_amd64 / linux_amd64）。
// 更新包按平台分发：程序只挑选与自身平台一致的包，避免在 Linux 容器里把 Windows exe
// 热替换进来导致更新后无法启动。
var goPlatform = runtime.GOOS + "_" + runtime.GOARCH

// assetSuffix 当前平台的更新包后缀（zichan_<版本><assetSuffix>.zip）。
var assetSuffix = "_" + goPlatform + ".zip"

// assetNameRe Release 资产命名约定（带版本命名，按当前平台匹配）。
var assetNameRe = regexp.MustCompile(`(?i)^zichan_.+_` + regexp.QuoteMeta(goPlatform) + `\.zip$`)

// exeExt 当前平台可执行文件扩展名（Windows .exe / 类 Unix 空）。
var exeExt = func() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}()

// Release 最新版本信息。
type Release struct {
	Tag      string // 版本号（tag）
	Notes    string // 更新说明（Release body）
	AssetURL string // 更新包下载地址（为空表示未找到符合命名的资产）
}

// Status 检查更新结果。
type Status struct {
	Current  string `json:"current"`             // 当前版本
	Latest   string `json:"latest"`              // 最新版本（tag）
	Notes    string `json:"notes,omitempty"`     // 更新说明
	Update   bool   `json:"update"`              // 是否有可用更新
	AssetURL string `json:"asset_url,omitempty"` // 更新包下载地址
}

// Check 查询 GitHub 最新 Release 并与当前版本比较；网络失败返回错误。
func Check() (*Status, error) {
	rel, err := latestRelease()
	if err != nil {
		return nil, err
	}
	st := &Status{Current: Version, Latest: rel.Tag, Notes: rel.Notes, AssetURL: rel.AssetURL}
	if rel.Tag != "" && compareVersions(Version, rel.Tag) < 0 && rel.AssetURL != "" {
		st.Update = true
	}
	return st, nil
}

// latestRelease 查询最新 Release：优先 GitHub API（能拿到更新说明与准确资产地址），
// 失败退回 releases/latest 302 重定向 trick（不跟随重定向读 Location 秒回，
// 不依赖 api.github.com，国内直连更稳）。
func latestRelease() (*Release, error) {
	rel, apiErr := latestViaAPI()
	if apiErr == nil && rel.AssetURL != "" {
		return rel, nil
	}
	red, redErr := latestViaRedirect()
	if redErr == nil {
		// v6.16.0: the redirect fallback fabricates AssetURL from the naming
		// convention without checking existence - verify before offering the
		// update, otherwise Check() advertises an update whose download 404s
		// three times and reports "全部下载源失败".
		if red.AssetURL != "" && !verifyAssetURL(red.AssetURL) {
			red.AssetURL = ""
		}
		return red, nil
	}
	if apiErr == nil {
		return rel, nil // API 拿到版本号但没匹配资产：至少返回版本号供展示
	}
	return nil, fmt.Errorf("API: %v；重定向: %v", apiErr, redErr)
}

// verifyAssetURL HEAD-checks that the update asset actually exists (the redirect
// fallback fabricates the URL from the naming convention without any existence
// check - Check() would otherwise advertise an update that downloads three 404s).
func verifyAssetURL(u string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200 || resp.StatusCode == 206
}

// latestViaAPI 调 GitHub API 取最新 Release 信息与符合命名约定的更新包地址。
func latestViaAPI() (*Release, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.github.com/repos/"+Repo+"/releases/latest", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var body struct {
		TagName string `json:"tag_name"`
		Body    string `json:"body"`
		Assets  []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&body); err != nil {
		return nil, err
	}
	out := &Release{Tag: body.TagName, Notes: body.Body}
	for _, a := range body.Assets {
		if a.BrowserDownloadURL == "" {
			continue
		}
		// 匹配当前平台带版本名；再兜底历史无版本命名（仅 Windows 老资产，向后兼容）。
		if assetNameRe.MatchString(a.Name) ||
			(runtime.GOOS == "windows" && strings.EqualFold(a.Name, "zichan_windows_amd64.zip")) {
			out.AssetURL = a.BrowserDownloadURL
			break
		}
	}
	return out, nil
}

// latestViaRedirect 通过 releases/latest 的 302 重定向解析最新 tag，
// 按命名约定拼出 zichan_<版本>_<GOOS>_<GOARCH>.zip 资产地址。
func latestViaRedirect() (*Release, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://github.com/"+Repo+"/releases/latest", nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // 不跟随重定向，读 Location 即返回
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	const marker = "/releases/tag/"
	loc := resp.Header.Get("Location")
	i := strings.LastIndex(loc, marker)
	if i < 0 {
		return nil, errors.New("Location 头缺少 tag")
	}
	tag := loc[i+len(marker):]
	if tag == "" || strings.ContainsAny(tag, "/?") {
		return nil, errors.New("tag 解析失败")
	}
	ver := strings.TrimPrefix(tag, "v")
	return &Release{
		Tag:      tag,
		AssetURL: "https://github.com/" + Repo + "/releases/download/" + tag + "/zichan_" + ver + assetSuffix,
	}, nil
}

// versionNums 解析 vX.Y.Z 为数字切片；含非数字段返回 nil（视为无法比较）。
func versionNums(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(strings.ToLower(v)), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	nums := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			return nil
		}
		nums = append(nums, n)
	}
	return nums
}

// compareVersions 比较 semver 风格版本：>0 a 更新，<0 b 更新，0 相同或无法比较。
func compareVersions(a, b string) int {
	na, nb := versionNums(a), versionNums(b)
	if na == nil || nb == nil {
		return 0
	}
	for i := 0; i < len(na) || i < len(nb); i++ {
		var xa, xb int
		if i < len(na) {
			xa = na[i]
		}
		if i < len(nb) {
			xb = nb[i]
		}
		if xa != xb {
			return xa - xb
		}
	}
	return 0
}

// Job 一次更新任务的运行状态（与 tools.Job 字段对齐，前端轮询展示复用同一交互）。
type Job struct {
	State    string `json:"state"`           // running / done / error
	Message  string `json:"message"`         // 人读状态（含进度）
	Error    string `json:"error,omitempty"` // 失败原因
	Progress int64  `json:"progress"`        // 已下载字节
	Total    int64  `json:"total"`           // 总字节（HTTP 未给出时为 0）
}

// Manager 自更新管理器：同一时刻仅允许一个更新任务。
type Manager struct {
	mu      sync.Mutex
	job     *Job
	exePath string // 当前可执行文件绝对路径
}

// NewManager 构造更新管理器（定位当前可执行文件）。
func NewManager() (*Manager, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("定位当前程序失败: %w", err)
	}
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	return &Manager{exePath: exe}, nil
}

// Start 启动检查+更新任务；重复启动返回错误。
func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.job != nil && m.job.State == "running" {
		return errors.New("更新任务正在进行中")
	}
	m.job = &Job{State: "running", Message: "准备更新…"}
	go m.run()
	return nil
}

// Status 返回当前任务状态副本；无任务返回 nil。
func (m *Manager) Status() *Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.job == nil {
		return nil
	}
	j := *m.job
	return &j
}

// run 执行完整更新流程：检查 → 下载（多源+看门狗）→ 解压 → 热替换。
func (m *Manager) run() {
	fail := func(format string, args ...any) {
		m.mu.Lock()
		m.job.State, m.job.Error, m.job.Message = "error", fmt.Sprintf(format, args...), "更新失败"
		msg := m.job.Error
		m.mu.Unlock()
		notify.Publish(notify.KindLog, "", "[update] 更新失败: "+msg)
	}
	m.setMsg("检查新版本…")
	rel, err := latestRelease()
	if err != nil {
		fail("检查失败: %v", err)
		return
	}
	if rel.AssetURL == "" {
		fail("Release %s 未找到 zichan_*_%s.zip 更新包（资产命名约定见 internal/update 包注释）", rel.Tag, goPlatform)
		return
	}
	if compareVersions(Version, rel.Tag) >= 0 {
		m.mu.Lock()
		m.job.State, m.job.Message = "done", "当前已是最新版本 "+Version
		m.mu.Unlock()
		return
	}
	// 多源候选：直连在前、镜像加速兜底。
	var urls []string
	for _, p := range append([]string{""}, mirrorPrefixes...) {
		urls = append(urls, p+rel.AssetURL)
	}
	var data []byte
	for _, u := range urls {
		m.mu.Lock()
		m.job.Message, m.job.Progress, m.job.Total = "开始下载 "+rel.Tag, 0, 0
		m.mu.Unlock()
		d, err := m.fetchAsset(u)
		if err == nil {
			data = d
			break
		}
		m.mu.Lock()
		m.job.Message = "源尝试失败(" + u + "): " + err.Error()
		m.mu.Unlock()
	}
	if data == nil {
		fail("全部下载源失败（目标版本 %s）", rel.Tag)
		return
	}
	m.setMsg("解压校验…")
	if err := m.install(data); err != nil {
		fail("%v", err)
		return
	}
	msg := "已更新到 " + rel.Tag + "，请重启程序生效"
	m.mu.Lock()
	m.job.State, m.job.Message = "done", msg
	m.mu.Unlock()
	notify.Publish(notify.KindLog, "", "[update] "+msg)
}

// setMsg 更新任务状态文案。
func (m *Manager) setMsg(s string) {
	m.mu.Lock()
	m.job.Message = s
	m.mu.Unlock()
}

// fetchAsset 单地址下载更新包到内存，带停滞/总预算两级看门狗（与 tools 包同策略）。
func (m *Manager) fetchAsset(u string) ([]byte, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const (
		sourceBudget = 8 * time.Minute  // 单源总预算
		stallLimit   = 60 * time.Second // 无字节停滞上限
	)
	var (
		start      = time.Now()
		lastData   = time.Now().UnixNano() // atomic：最近一次读到字节的 unix nano
		stopMu     sync.Mutex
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
					stopMu.Lock()
					stopReason = reason
					stopMu.Unlock()
					cancel()
					return
				}
			}
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		stopMu.Lock()
		r := stopReason
		stopMu.Unlock()
		if r != "" {
			return nil, fmt.Errorf("%s（看门狗切断）", r)
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	// v6.6.1：更新包大小上限（原实现整体读进内存且无上限——异常镜像返回无限流
	// 时 8 分钟预算内可持续追加数百 MB 把进程 OOM；正常包最大 ~20MB，上限给足余量）。
	const maxPackSize = 256 << 20
	if resp.ContentLength > maxPackSize {
		return nil, fmt.Errorf("更新包超过大小上限 %s，已中止", byteCount(maxPackSize))
	}
	m.mu.Lock()
	m.job.Total = resp.ContentLength
	m.job.Progress = 0
	m.mu.Unlock()
	buf := make([]byte, 0, 4<<20)
	chunk := make([]byte, 64<<10)
	for {
		n, err := resp.Body.Read(chunk)
		if n > 0 {
			atomic.StoreInt64(&lastData, time.Now().UnixNano())
			buf = append(buf, chunk[:n]...)
			if int64(len(buf)) > maxPackSize {
				return nil, fmt.Errorf("更新包超过大小上限 %s，已中止", byteCount(maxPackSize))
			}
			pct := ""
			if m.job.Total > 0 {
				pct = fmt.Sprintf(" %.0f%%", float64(len(buf))/float64(m.job.Total)*100)
			}
			m.mu.Lock()
			m.job.Progress = int64(len(buf))
			m.job.Message = "下载中… " + byteCount(int64(len(buf))) + pct
			m.mu.Unlock()
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			stopMu.Lock()
			r := stopReason
			stopMu.Unlock()
			if r != "" {
				return nil, fmt.Errorf("%s（看门狗切断，已下载 %s）", r, byteCount(int64(len(buf))))
			}
			return nil, fmt.Errorf("下载中断: %w", err)
		}
	}
	if len(buf) == 0 {
		return nil, errors.New("下载内容为空")
	}
	return buf, nil
}

// install 解出更新包中的新版本体并热替换当前可执行文件（按平台匹配 zip 内文件：
// Windows 找与当前程序同名的 .exe 或包内唯一 .exe；类 Unix 找 zichan 二进制或
// zip 内唯一可执行文件）。旧文件改名 <exe>.old 备份（Windows 允许改名运行中的
// 程序、不允许删除；类 Unix 可直接覆盖运行中的程序，同样走 .old 备份保持一致），
// 新文件先写 <exe>.new 再改名就位；就位失败自动回滚，保证程序仍可启动。
// 更新后与 Windows 一致：需重启程序（容器场景为重启容器）生效。
func (m *Manager) install(data []byte) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("更新包不是合法 zip: %w", err)
	}
	exeName := filepath.Base(m.exePath)
	binaryType := func(name string) bool {
		if runtime.GOOS == "windows" {
			return strings.EqualFold(filepath.Ext(name), ".exe")
		}
		return !strings.HasSuffix(strings.ToLower(name), ".zip") // Linux 包内无扩展名二进制
	}
	var picked *zip.File
	for _, f := range zr.File {
		if !f.FileInfo().IsDir() && strings.EqualFold(filepath.Base(f.Name), exeName) {
			picked = f
			break
		}
	}
	if picked == nil {
		// 兜底：包内只有一个可执行文件时直接采用（发行包改名也能用）。
		for _, f := range zr.File {
			if f.FileInfo().IsDir() || !binaryType(f.Name) {
				continue
			}
			if picked != nil {
				return errors.New("更新包内有多个可执行文件且无一与当前程序同名，无法确定目标")
			}
			picked = f
		}
	}
	if picked == nil {
		return errors.New("更新包内未找到可执行文件")
	}
	// v6.16.0 best-effort integrity: reject absurdly small payloads (a valid
	// release binary is >10MB; a truncated/fake entry would be far below).
	if picked.UncompressedSize64 < 1<<20 {
		return fmt.Errorf("更新包内可执行文件过小 (%d bytes)，疑似截断/伪造包", picked.UncompressedSize64)
	}
	newPath := m.exePath + ".new"
	if err := copyZipEntry(picked, newPath); err != nil {
		_ = os.Remove(newPath) // v6.16.0: clean the partial .new residue on failure
		return fmt.Errorf("解压失败: %w", err)
	}
	oldPath := m.exePath + ".old"
	_ = os.Remove(oldPath)
	if err := os.Rename(m.exePath, oldPath); err != nil {
		_ = os.Remove(newPath)
		return fmt.Errorf("备份旧程序失败: %w", err)
	}
	if err := os.Rename(newPath, m.exePath); err != nil {
		// v6.16.0 rev2: rollback failure must not be swallowed - if both renames
		// fail, the binary only exists as <exe>.old and the next start finds nothing.
		if rbErr := os.Rename(oldPath, m.exePath); rbErr != nil {
			return fmt.Errorf("新程序就位失败（%w），且回滚也失败（%v）——原程序已保留为 %s，请手动改回原名后重启", err, rbErr, oldPath)
		}
		_ = os.Remove(newPath) // v6.6.1：清理半途的 .new 残留
		return fmt.Errorf("新程序就位失败: %w", err)
	}
	if runtime.GOOS != "windows" {
		// 类 Unix：重命名不继承执行位，确保新程序可直接启动。
		if fi, e := os.Stat(m.exePath); e == nil {
			_ = os.Chmod(m.exePath, fi.Mode()|0o111)
		}
	}
	return nil
}

// copyZipEntry 拷贝单个 zip 条目到目标路径。
func copyZipEntry(f *zip.File, dst string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, rc); err != nil {
		_ = out.Close()
		return err
	}
	// v6.16.0: check Close - a flush error would otherwise mark a truncated
	// binary as installed (the tools-side copyZipEntry already does this).
	return out.Close()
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
