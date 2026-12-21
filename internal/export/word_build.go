package export

// word_build.go — Word 报告共用部件（风险派生 / 工具章节 / 状态短文案）。
// v6.14：旧《公共网络资产整理》构建器已由 report_word.go 的 v2 报告替代。

import (
	"strconv"
	"strings"
)

// domainStatusTitle 聚合行「状态/title」列：HTTP 标题优先，其次状态码，两者皆无给占位符。
func domainStatusTitle(r domainRow) string {
	switch {
	case r.Title != "":
		return r.Title
	case r.Status > 0:
		return strconv.Itoa(r.Status) + " " + httpStatusText(r.Status)
	default:
		return "-"
	}
}

// wordRiskAdvice 按优先级派生「危害 / 修改建议」列：
// 敏感信息 > 高危暴露面 > 已下线 > 风险标题 > 存活无响应 > 正常在线。
func wordRiskAdvice(r domainRow, statusTitle string) (string, string) {
	switch {
	case r.Leaks != "":
		return "敏感信息泄露", "核查并下线相关接口，避免密钥 / 内部信息对外暴露"
	case r.Exposure != "":
		return "高危暴露面", "限制此类管理 / 调试接口的公网访问，增加鉴权"
	case r.Removed != nil:
		return "域名已下线", "确认资产归属，必要时在 DNS 处注销防劫持"
	case isRiskTitle(statusTitle):
		return "登录入口暴露公网", "增加登录防护（验证码 / 限流 / 双因素），非必要不对外开放"
	}
	// 存活且带 Web 指纹（端口/协议/响应）但无标题与状态码：疑似非 Web 服务，
	// 仅当组内完全没有 Web 痕迹时才提示（纯域名待探测记录不算）。
	if r.Title == "" && r.Status == 0 && (len(r.Ports) > 0 || len(r.Services) > 0) &&
		r.Server == "" && len(r.IPs) > 0 {
		return "存活但无 Web 响应", "确认服务用途；非业务端口建议关闭或加访问控制"
	}
	return "", ""
}

// isRiskTitle 标题含登录 / 管理等关键词视为风险入口。
func isRiskTitle(title string) bool {
	if title == "" {
		return false
	}
	title = strings.ToLower(title)
	for _, kw := range []string{"登录", "登陆", "管理", "后台", "login", "admin", "dashboard", "console"} {
		if strings.Contains(title, kw) {
			return true
		}
	}
	return false
}

// httpStatusText 常见 HTTP 状态码英文短描述（模板形态「403 Forbidden」）。
func httpStatusText(code int) string {
	switch code {
	case 200:
		return "OK"
	case 301:
		return "Moved Permanently"
	case 302:
		return "Found"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 500:
		return "Internal Server Error"
	case 502:
		return "Bad Gateway"
	case 503:
		return "Service Unavailable"
	case 504:
		return "Gateway Time-out"
	}
	return ""
}

// wordToolSection 工具整理章节（模板固定文案；逐行无 spacing 对齐用户模板）。
func wordToolSection() []any {
	out := []any{paraH2("1.工具整理"), paraBody12("使用工具:")}
	for _, t := range []string{"subfinder", "Layer子域名挖掘机", "web finder", "httpx"} {
		out = append(out, paraBody12(t))
	}
	out = append(out, paraBody12(""))
	out = append(out, paraBody12("搜索引擎:"))
	for _, t := range []string{"fofa", "360网络空间测绘", "censys", "certspotter", "chinaz", "github", "intelx", "shodan", "urlscan", "zoomeye"} {
		out = append(out, paraBody12(t))
	}
	return out
}
