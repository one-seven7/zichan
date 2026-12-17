package tools

// 各网络空间测绘 / 情报平台 API Key 在线验证。
// 每个平台用「最小开销」的真实请求验证：命中配额或余额不足也视为 key 本身有效；
// 认证失败（401/403 或业务错误码）视为无效。

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// CheckResult 单个平台 key 的验证结果。
type CheckResult struct {
	Name    string `json:"name"`    // 平台标识（与 settings 键对应）
	Label   string `json:"label"`   // 显示名
	OK      bool   `json:"ok"`      // true=验证通过
	Message string `json:"message"` // 人读结果（成功含配额/条数，失败含原因）
}

// verifier 单平台验证函数：vals 为该平台需要的全部凭据，返回 (有效, 人读消息, 错误)。
type verifier func(ctx context.Context, vals map[string]string) (bool, string, error)

// platformVerifiers 平台验证注册表（键名与 settings 表键对应）。
var platformVerifiers = map[string]struct {
	label string
	run   verifier
}{
	"fofa_key":          {"FOFA", checkFofa},
	"hunter_key":        {"鹰图 Hunter", checkHunter},
	"quake_token":       {"360 Quake", checkQuake},
	"zoomeye_key":       {"ZoomEye", checkZoomEye},
	"censys":            {"Censys", checkCensys},
	"shodan_key":        {"Shodan", checkShodan},
	"certspotter_token": {"Certspotter", checkCertspotter},
	"chinaz_key":        {"站长之家 chinaz", checkChinaz},
	"intelx_key":        {"Intelligence X", checkIntelX},
	"urlscan_key":       {"urlscan.io", checkURLScan},
	"securitytrails_key": {"SecurityTrails", checkSecurityTrails},
	"github_token":      {"GitHub", checkGitHub},
	"virustotal_key":    {"VirusTotal", checkVirusTotal},
}

// SupportKeyCheck 该平台是否支持 key 验证。
func SupportKeyCheck(name string) bool {
	_, ok := platformVerifiers[name]
	return ok
}

// CheckKey 用真实 API 验证指定平台的 key。
// vals 为该平台需要的全部凭据（如 censys 需要 censys_id + censys_secret 两键）。
func CheckKey(ctx context.Context, name string, vals map[string]string) CheckResult {
	info, ok := platformVerifiers[name]
	if !ok {
		return CheckResult{Name: name, Label: name, Message: "不支持验证的平台"}
	}
	res := CheckResult{Name: name, Label: info.label}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ok2, msg, err := info.run(cctx, vals)
	if err != nil {
		res.Message = "验证请求失败: " + err.Error()
		return res
	}
	res.OK = ok2
	res.Message = msg
	return res
}

// httpClient 统一验证用 HTTP 客户端。
var httpClient = &http.Client{Timeout: 25 * time.Second}

// httpJSON 发起请求并读取响应体（限制 4MB），返回状态码与响应体。
func httpJSON(ctx context.Context, req *http.Request) (int, []byte, error) {
	req.Header.Set("User-Agent", "zichan/1.0")
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

// checkFofa FOFA：GET search/all?from=1&size=1（仅 key 认证，最小查询）。
func checkFofa(ctx context.Context, vals map[string]string) (bool, string, error) {
	key := strings.TrimSpace(vals["fofa_key"])
	if key == "" {
		return false, "未填写 key", nil
	}
	auth := base64.StdEncoding.EncodeToString([]byte(key))
	q := base64.StdEncoding.EncodeToString([]byte(`title="test"`))
	u := "https://fofa.info/api/v1/search/all?key=" + url.QueryEscape(auth) +
		"&qbase64=" + url.QueryEscape(q) + "&from=1&size=1"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	code, body, err := httpJSON(ctx, req)
	if err != nil {
		return false, "", err
	}
	var fr struct {
		Error  bool   `json:"error"`
		ErrMsg string `json:"errmsg"`
		Size   int    `json:"size"`
	}
	// v6.6.1：必须检查解析错误——网关/旁路认证返回 200+HTML 时零值恰好命中成功
	// 条件（fr.Error=false + code==200），会把填错的 key 误报「验证通过」。
	if err := json.Unmarshal(body, &fr); err != nil {
		return false, "响应不是合法 JSON（网关/网络异常）", nil
	}
	if fr.Error {
		// 配额/积分不足也说明认证已通过，key 本身有效。
		if strings.Contains(fr.ErrMsg, "PVP") || strings.Contains(fr.ErrMsg, "配额") ||
			strings.Contains(fr.ErrMsg, "余额") || strings.Contains(fr.ErrMsg, "fpoints") {
			return true, "key 有效（当前查询受限: " + fr.ErrMsg + "）", nil
		}
		return false, "FOFA 拒绝: " + fr.ErrMsg, nil
	}
	if code != 200 {
		return false, fmt.Sprintf("HTTP %d", code), nil
	}
	return true, fmt.Sprintf("验证通过（查询返回 %d 条）", fr.Size), nil
}

// checkHunter 鹰图：GET openApi/search，is_web=3 一次最小查询。
func checkHunter(ctx context.Context, vals map[string]string) (bool, string, error) {
	key := strings.TrimSpace(vals["hunter_key"])
	if key == "" {
		return false, "未填写 key", nil
	}
	q := base64.StdEncoding.EncodeToString([]byte(`domain="example.com"`))
	u := "https://hunter.qianxin.com/openApi/search?api-key=" + url.QueryEscape(key) +
		"&search=" + url.QueryEscape(q) + "&page=1&page_size=1&is_web=3"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	code, body, err := httpJSON(ctx, req)
	if err != nil {
		return false, "", err
	}
	var hr struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Total int `json:"total"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &hr); err != nil {
		return false, "响应不是合法 JSON（网关/网络异常）", nil
	}
	if code == 401 || code == 403 {
		return false, fmt.Sprintf("HTTP %d，key 无效或无权限", code), nil
	}
	if hr.Code == 200 {
		return true, fmt.Sprintf("验证通过（本次查询返回 %d 条）", hr.Data.Total), nil
	}
	// 积分/配额类错误：key 已通过认证，只是配额不足。
	if strings.Contains(hr.Message, "积分") || strings.Contains(hr.Message, "配额") ||
		strings.Contains(hr.Message, "次数") {
		return true, "key 有效（" + hr.Message + "）", nil
	}
	return false, "Hunter 错误: " + hr.Message, nil
}


// checkQuake 360 Quake：POST search/quake_service（X-QuakeToken 头）。
func checkQuake(ctx context.Context, vals map[string]string) (bool, string, error) {
	tok := strings.TrimSpace(vals["quake_token"])
	if tok == "" {
		return false, "未填写 token", nil
	}
	body, _ := json.Marshal(map[string]any{"query": `domain:"example.com"`, "start": 0, "size": 1})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://quake.360.net/api/v3/search/quake_service", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-QuakeToken", tok)
	code, respBody, err := httpJSON(ctx, req)
	if err != nil {
		return false, "", err
	}
	var qr struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    []any  `json:"data"`
	}
	if err := json.Unmarshal(respBody, &qr); err != nil {
		return false, "响应不是合法 JSON（网关/网络异常）", nil
	}
	if code == 401 || code == 403 {
		return false, fmt.Sprintf("HTTP %d，token 无效", code), nil
	}
	if qr.Code == 0 {
		return true, fmt.Sprintf("验证通过（查询返回 %d 条）", len(qr.Data)), nil
	}
	// 配额/积分类错误：认证已通过，token 本身有效。
	if strings.Contains(qr.Message, "配额") || strings.Contains(qr.Message, "积分") ||
		strings.Contains(qr.Message, "查询次数") {
		return true, "token 有效（" + qr.Message + "）", nil
	}
	return false, "Quake 错误: " + qr.Message, nil
}

// checkZoomEye ZoomEye v2：GET /v2/search/host（API-KEY 头）。
func checkZoomEye(ctx context.Context, vals map[string]string) (bool, string, error) {
	key := strings.TrimSpace(vals["zoomeye_key"])
	if key == "" {
		return false, "未填写 key", nil
	}
	u := "https://api.zoomeye.hk/v2/search/host?query=" + url.QueryEscape(`hostname:"example.com"`) + "&page=1"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("API-KEY", key)
	code, body, err := httpJSON(ctx, req)
	if err != nil {
		return false, "", err
	}
	var zr struct {
		Status    int    `json:"status"`
		Message   string `json:"message"`
		Available int    `json:"available"`
		Total     int    `json:"total"`
	}
	if err := json.Unmarshal(body, &zr); err != nil {
		return false, "响应不是合法 JSON（网关/网络异常）", nil
	}
	if code == 401 || code == 403 {
		return false, fmt.Sprintf("HTTP %d，key 无效（%s）", code, zr.Message), nil
	}
	if zr.Status == 200 {
		return true, fmt.Sprintf("验证通过（剩余配额 %d，查询返回 %d 条）", zr.Available, zr.Total), nil
	}
	if strings.Contains(zr.Message, "quota") || strings.Contains(zr.Message, "配额") {
		return true, "key 有效（" + zr.Message + "）", nil
	}
	return false, "ZoomEye 错误: " + orDefault(zr.Message, fmt.Sprintf("HTTP %d", code)), nil
}

// checkCensys Censys v2：POST hosts/search（Basic id:secret 认证）。
func checkCensys(ctx context.Context, vals map[string]string) (bool, string, error) {
	id := strings.TrimSpace(vals["censys_id"])
	secret := strings.TrimSpace(vals["censys_secret"])
	if id == "" || secret == "" {
		return false, "未填写 API ID 或 Secret", nil
	}
	body, _ := json.Marshal(map[string]any{"q": `domain: example.com`, "per_page": 1})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://search.censys.io/api/v2/hosts/search", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(id, secret)
	code, respBody, err := httpJSON(ctx, req)
	if err != nil {
		return false, "", err
	}
	var cr struct {
		Code   int    `json:"code"`
		Status string `json:"status"`
		Error  string `json:"error"`
		Result struct {
			Total int `json:"total"`
		} `json:"result"`
	}
	if err := json.Unmarshal(respBody, &cr); err != nil {
		return false, "响应不是合法 JSON（网关/网络异常）", nil
	}
	if code == 401 || code == 403 {
		return false, fmt.Sprintf("HTTP %d，API ID / Secret 无效", code), nil
	}
	if cr.Status == "ok" {
		return true, fmt.Sprintf("验证通过（查询返回 %d 条，免费账户每月有限额）", cr.Result.Total), nil
	}
	return false, "Censys 错误: " + orDefault(cr.Error, cr.Status), nil
}

// checkShodan Shodan：GET /api-info（只查账户信息，不消耗查询积分）。
func checkShodan(ctx context.Context, vals map[string]string) (bool, string, error) {
	key := strings.TrimSpace(vals["shodan_key"])
	if key == "" {
		return false, "未填写 key", nil
	}
	u := "https://api.shodan.io/api-info?key=" + url.QueryEscape(key)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	code, body, err := httpJSON(ctx, req)
	if err != nil {
		return false, "", err
	}
	var ir struct {
		Plan         string `json:"plan"`
		QueryCredits int    `json:"query_credits"`
		Error        string `json:"error"`
	}
	if err := json.Unmarshal(body, &ir); err != nil {
		return false, "响应不是合法 JSON（网关/网络异常）", nil
	}
	if code == 401 || code == 403 || ir.Error != "" {
		return false, "key 无效: " + orDefault(ir.Error, fmt.Sprintf("HTTP %d", code)), nil
	}
	msg := fmt.Sprintf("验证通过（套餐 %s，查询积分 %d）", orDefault(ir.Plan, "未知"), ir.QueryCredits)
	if ir.QueryCredits == 0 {
		msg += "；免费账户无 host/search 权限，扫描时该源会跳过"
	}
	return true, msg, nil
}


// checkCertspotter Certspotter：GET v1/issuances 带授权头（真实可用性检查）。
func checkCertspotter(ctx context.Context, vals map[string]string) (bool, string, error) {
	tok := strings.TrimSpace(vals["certspotter_token"])
	if tok == "" {
		return false, "未填写 token（匿名也可用，无需验证）", nil
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	code, body, err := httpJSON(ctx, req)
	if err != nil {
		return false, "", err
	}
	if code == 401 || code == 403 {
		return false, fmt.Sprintf("HTTP %d，token 无效", code), nil
	}
	if code == 429 {
		return true, "token 有效（当前触发速率限制，稍后自动恢复）", nil
	}
	if code == 200 {
		// v6.6.1：加 JSON 形态校验——网关 200+HTML 会误报「验证通过」。
		var arr []any
		if json.Unmarshal(body, &arr) != nil {
			return false, "响应不是合法 JSON（网关/网络异常）", nil
		}
		return true, "验证通过", nil
	}
	return false, fmt.Sprintf("HTTP %d: %s", code, truncStr2(string(body), 120)), nil
}

// checkChinaz 站长之家：GET apidata Domain 接口最小查询。
func checkChinaz(ctx context.Context, vals map[string]string) (bool, string, error) {
	key := strings.TrimSpace(vals["chinaz_key"])
	if key == "" {
		return false, "未填写 key", nil
	}
	u := "https://apidata.chinaz.com/CallAPI/Domain?apikey=" + url.QueryEscape(key) + "&domain=example.com"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	code, body, err := httpJSON(ctx, req)
	if err != nil {
		return false, "", err
	}
	var cr struct {
		StateCode    int    `json:"StateCode"`
		Status       string `json:"Status"`
		ErrorMessage string `json:"ErrorMessage"`
	}
	if err := json.Unmarshal(body, &cr); err != nil {
		return false, "响应不是合法 JSON（网关/网络异常）", nil
	}
	if cr.StateCode == 0 {
		return true, "验证通过", nil
	}
	if code == 401 || code == 403 {
		return false, fmt.Sprintf("HTTP %d，key 无效", code), nil
	}
	return false, "chinaz 错误: " + orDefault(cr.ErrorMessage, cr.Status), nil
}

// checkIntelX IntelX：GET /account/balance（最省资源的账户校验）。
func checkIntelX(ctx context.Context, vals map[string]string) (bool, string, error) {
	key := strings.TrimSpace(vals["intelx_key"])
	if key == "" {
		return false, "未填写 key", nil
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://2.intelx.io/account/balance", nil)
	req.Header.Set("x-k", key)
	code, body, err := httpJSON(ctx, req)
	if err != nil {
		return false, "", err
	}
	var br struct {
		Status  int `json:"status"`
		Balance struct {
			CallsRemaining int `json:"calls_remaining"`
		} `json:"balance"`
	}
	if err := json.Unmarshal(body, &br); err != nil {
		return false, "响应不是合法 JSON（网关/网络异常）", nil
	}
	if code == 401 || code == 403 {
		return false, fmt.Sprintf("HTTP %d，key 无效", code), nil
	}
	if code == 200 && br.Status == 0 {
		return true, fmt.Sprintf("验证通过（剩余调用 %d）", br.Balance.CallsRemaining), nil
	}
	return false, fmt.Sprintf("IntelX 拒绝（HTTP %d status %d），请检查 key 与套餐", code, br.Status), nil
}

// checkURLScan urlscan.io：GET /v1/user/username（key 账户校验）。
func checkURLScan(ctx context.Context, vals map[string]string) (bool, string, error) {
	key := strings.TrimSpace(vals["urlscan_key"])
	if key == "" {
		return false, "未填写 key（匿名检索也可用，无需验证）", nil
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://urlscan.io/api/v1/user/username", nil)
	req.Header.Set("API-Key", key)
	code, body, err := httpJSON(ctx, req)
	if err != nil {
		return false, "", err
	}
	var ur struct {
		Username string `json:"username"`
	}
	if err := json.Unmarshal(body, &ur); err != nil {
		return false, "响应不是合法 JSON（网关/网络异常）", nil
	}
	if code == 200 && ur.Username != "" {
		return true, "验证通过（账户 " + ur.Username + "）", nil
	}
	if code == 401 || code == 403 {
		return false, fmt.Sprintf("HTTP %d，key 无效", code), nil
	}
	return false, fmt.Sprintf("HTTP %d", code), nil
}

// checkSecurityTrails SecurityTrails：GET /v1/account/usage（账户用量，不耗查询配额）。
func checkSecurityTrails(ctx context.Context, vals map[string]string) (bool, string, error) {
	key := strings.TrimSpace(vals["securitytrails_key"])
	if key == "" {
		return false, "未填写 key", nil
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.securitytrails.com/v1/account/usage", nil)
	req.Header.Set("APIKEY", key)
	req.Header.Set("Accept", "application/json")
	code, body, err := httpJSON(ctx, req)
	if err != nil {
		return false, "", err
	}
	var ur struct {
		Allowed int `json:"allowed_monthly_usage"`
		Used    int `json:"monthly_usage"`
	}
	if err := json.Unmarshal(body, &ur); err != nil {
		return false, "响应不是合法 JSON（网关/网络异常）", nil
	}
	if code == 401 || code == 403 {
		return false, fmt.Sprintf("HTTP %d，key 无效", code), nil
	}
	if code == 200 {
		return true, fmt.Sprintf("验证通过（本月已用 %d / 额度 %d）", ur.Used, ur.Allowed), nil
	}
	return false, fmt.Sprintf("HTTP %d", code), nil
}

// checkGitHub GitHub：GET /user（token 身份校验，不消耗搜索配额）。
func checkGitHub(ctx context.Context, vals map[string]string) (bool, string, error) {
	tok := strings.TrimSpace(vals["github_token"])
	if tok == "" {
		return false, "未填写 token", nil
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/vnd.github+json")
	code, body, err := httpJSON(ctx, req)
	if err != nil {
		return false, "", err
	}
	var ur struct {
		Login string `json:"login"`
	}
	if err := json.Unmarshal(body, &ur); err != nil {
		return false, "响应不是合法 JSON（网关/网络异常）", nil
	}
	if code == 401 {
		return false, "token 无效或已过期", nil
	}
	if code == 200 && ur.Login != "" {
		return true, "验证通过（账户 " + ur.Login + "）", nil
	}
	return false, fmt.Sprintf("HTTP %d", code), nil
}

// checkVirusTotal VirusTotal：GET /users/{self}/overall_quotas（配额校验，不耗扫描额度）。
func checkVirusTotal(ctx context.Context, vals map[string]string) (bool, string, error) {
	key := strings.TrimSpace(vals["virustotal_key"])
	if key == "" {
		return false, "未填写 key", nil
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.virustotal.com/api/v3/users/{self}/overall_quotas", nil)
	req.Header.Set("x-apikey", key)
	req.Header.Set("Accept", "application/json")
	code, body, err := httpJSON(ctx, req)
	if err != nil {
		return false, "", err
	}
	var qr struct {
		Data struct {
			Attributes struct {
				Quotas struct {
					ApiRequestsHourly struct {
						Used    int `json:"used"`
						Allowed int `json:"allowed"`
					} `json:"api_requests_hourly"`
				} `json:"quotas"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &qr); err != nil {
		return false, "响应不是合法 JSON（网关/网络异常）", nil
	}
	if code == 401 || code == 403 {
		return false, fmt.Sprintf("HTTP %d，key 无效", code), nil
	}
	if code == 200 {
		q := qr.Data.Attributes.Quotas.ApiRequestsHourly
		return true, fmt.Sprintf("验证通过（本小时已用 %d / 额度 %d）", q.Used, q.Allowed), nil
	}
	return false, fmt.Sprintf("HTTP %d", code), nil
}

// orDefault 空串默认值。
func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// truncStr2 截断字符串到 n 字符（包内简写，避免与 collect 包同名函数混淆）。
func truncStr2(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
