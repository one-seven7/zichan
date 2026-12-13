// Package collect - screenshot.go 资产截图。
// 复用外部 httpx 的 -screenshot 能力（其内部调用本机 Chrome/Chromium 无头渲染）：
// 未安装外部 httpx 或截图开关关闭时静默跳过，不影响主流程。
// 截图文件落盘 <数据目录>/screenshots/，asset.screenshot 存文件名，
// Web 层经 /screenshots/{name}（登录门禁内）提供给前端查看。
package collect

import (
	"os"
	"path/filepath"
	"strings"
)

// EnsureScreenshotDir 确保截图目录存在并返回其绝对路径；dir 为空返回空串。
func EnsureScreenshotDir(dir string) string {
	if dir == "" {
		return ""
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	return dir
}

// screenshotFileName httpx 保存的截图文件名（取路径基名，去掉时序后缀以外的装饰）。
func screenshotFileName(p string) string {
	if p == "" {
		return ""
	}
	base := filepath.Base(strings.ReplaceAll(p, `\`, `/`))
	if !strings.HasSuffix(strings.ToLower(base), ".png") && !strings.HasSuffix(strings.ToLower(base), ".jpg") && !strings.HasSuffix(strings.ToLower(base), ".jpeg") {
		return ""
	}
	return base
}

// ScreenshotEnabled 截图功能是否开启（settings screenshot_enabled=1）。
func ScreenshotEnabled(opt Options) bool {
	return opt.Tools[SetScreenshotEnable] == "1"
}