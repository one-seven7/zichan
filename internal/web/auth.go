// auth.go 实现单账户登录与会话：固定用户名 zichan，首次启动自动生成随机
// 字母数字密码（bcrypt 哈希落库 settings.auth_pass，明文仅打印一次到控制台）；
// 会话为 HMAC-SHA256 签名 Cookie（密钥存 settings.auth_secret，修改密码后
// 重新生成密钥即可作废全部旧会话）。无独立账户表，全部复用 settings 键值。
package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "embed" // 登录页静态资源内嵌

	"golang.org/x/crypto/bcrypt"

	"zichan/internal/store"
)

//go:embed static/login.html
var loginPage []byte

const (
	authUsername      = "zichan"            // 固定管理账户名（单账户部署）
	settingAuthPass   = "auth_pass"         // settings 键：bcrypt 密码哈希
	settingAPIToken   = "api_token"         // settings 键：API Token（v6.12.0，空=禁用）
	settingAuthSecret = "auth_secret"       // settings 键：会话签名密钥（hex）
	settingAuthPend   = "auth_pending_pass" // settings 键：首次密码一次性展示（登录页读取后立即删除）
	sessionCookie     = "zichan_session"    // 会话 Cookie 名
	sessionTTL        = 12 * time.Hour      // 会话有效期
	maxLoginFails     = 5                   // 连续失败锁定阈值
	loginLockDur      = time.Minute         // 锁定时长
)

// firstLoginBanner 首次生成密码时打印的醒目提示（{{ADDR}}/{{PASSWORD}} 由代码填充）。
// 同一密码也临时透出到登录页展示（auth_pending_pass，首次登录成功后立即清除），
// 容器部署下控制台日志易被忽略/乱码，网页通道兜底。
const firstLoginBanner = `
==============================================================
  首次启动已自动生成管理账户，请立即记录（明文仅显示这一次）：
      用户名: zichan
      密  码: {{PASSWORD}}
  打开网页登录页（默认 http://{{ADDR}}/login）使用该账户登录。
  忘记密码：删除数据库 settings 表 auth_pass 键（或整个 data 目录）
  后重启，程序会重新生成随机密码并再次打印。
==============================================================
`

// authManager 登录账户与会话状态（进程内单例，挂在 Server 上）。
type authManager struct {
	// sign 在每个请求上并发读 secret，changePassword 会热替换 secret：
	// 用 RWMutex 区分读写，避免 []byte 并发读写数据竞争。
	mu     sync.RWMutex
	store  *store.Store
	secret []byte // 会话签名密钥
	// v6.16.0: per-IP failure tracking - the process-global counter let any source
	// lock the single account (5 wrong passwords from anywhere locked the admin
	// out, and low-rate failures kept it permanently locked).
	fails      map[string]*ipFail
	failsMu    sync.Mutex
	apiToken   string // v6.12.0 API Token 缓存（60s 刷新）
	apiTokenAt time.Time
}

// newAuthManager 初始化认证：确保签名密钥存在；密码缺失时生成随机密码
// 并醒目打印到控制台（仅首次），同时临时存入 auth_pending_pass 供登录页
// 一次性展示（成功登录后立即清除）。addr 为监听地址，用于提示信息。
func newAuthManager(st *store.Store, addr string) (*authManager, error) {
	a := &authManager{store: st, fails: make(map[string]*ipFail)}
	secret, err := st.GetSetting(settingAuthSecret)
	if err != nil {
		return nil, err
	}
	if secret == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, fmt.Errorf("生成会话密钥失败: %w", err)
		}
		secret = hex.EncodeToString(b)
		if err := st.SetSetting(settingAuthSecret, secret); err != nil {
			return nil, err
		}
	}
	if a.secret, err = hex.DecodeString(secret); err != nil {
		return nil, fmt.Errorf("会话密钥不合法: %w", err)
	}
	hash, err := st.GetSetting(settingAuthPass)
	if err != nil {
		return nil, err
	}
	if hash == "" {
		pw, err := genPassword(14)
		if err != nil {
			return nil, err
		}
		h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if err != nil {
			return nil, err
		}
		if err := st.SetSetting(settingAuthPass, string(h)); err != nil {
			return nil, err
		}
		// 网页通道：明文临时落 auth_pending_pass，登录页匿名读取（读后即删）。
		// 与横幅同一明文，两个通道谁先被看到都行；登录成功即作废。
		if err := st.SetSetting(settingAuthPend, pw); err != nil {
			return nil, err
		}
		fmt.Print(strings.ReplaceAll(strings.ReplaceAll(firstLoginBanner,
			"{{PASSWORD}}", pw), "{{ADDR}}", addr))
	}
	return a, nil
}

// genPassword 生成 n 位随机字母数字密码（剔除易混淆的 i/l/o/I/L/O/0/1）。
func genPassword(n int) (string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成随机密码失败: %w", err)
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b), nil
}

// verify 校验登录密码；连续失败达到阈值临时锁定（防暴力破解）。
// v6.6.1 修复：bcrypt（约 60-100ms）不再持有 a.mu 写锁执行——原先所有已登录请求的
// sign() 都要抢同一把锁的读锁，匿名洪泛 /api/auth/login 会把全部 /api/* 串行阻塞。
// 顺序：锁内快速检查锁定态 → 锁外做 bcrypt → 锁内更新失败计数。
// ipFail per-IP login failure state (v6.16.0: the process-global counter let
// any source lock the single account out; per-IP keys isolate strangers).
type ipFail struct {
	n     int
	until time.Time
	last  time.Time // v6.16.0: idle-expiry timestamp
}

func (a *authManager) verify(password, ip string) (bool, string) {
	a.failsMu.Lock()
	if st := a.fails[ip]; st != nil && st.until.After(time.Now()) {
		remaining := int(time.Until(st.until).Seconds()) + 1
		a.failsMu.Unlock()
		return false, fmt.Sprintf("失败次数过多，已锁定 %d 秒", remaining)
	}
	a.failsMu.Unlock()
	hash, err := a.store.GetSetting(settingAuthPass)
	if err != nil || hash == "" {
		return false, "系统尚未初始化密码，请重启程序"
	}
	ok := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
	a.failsMu.Lock()
	defer a.failsMu.Unlock()
	st := a.fails[ip]
	if !ok {
		if st == nil {
			st = &ipFail{}
			a.fails[ip] = st
		}
		st.n++
		st.last = time.Now()
		if st.n >= maxLoginFails {
			st.until = time.Now().Add(loginLockDur)
			st.n = 0
			return false, "密码错误次数过多，锁定 60 秒"
		}
		// v6.16.1 fix: trim 必须在新条目初始化之后运行——原先 trim 在插入后、
		// n++ 之前执行，刚创建的条目（n=0、until 零值）满足 idle 判定，被自己
		// 触发的 trim 立即删除：fails 一旦超过 256 条（正是 trim 设计要扛的
		// 分布式爆破场景），新 IP 的失败计数永远停在第一次、锁定永不生效。
		a.trimFailsLocked()
		return false, fmt.Sprintf("密码错误（剩余 %d 次尝试）", maxLoginFails-st.n)
	}
	delete(a.fails, ip)
	return true, ""
}

// trimFailsLocked lazily drops stale entries (caller holds failsMu).
// Must run after the triggering entry is initialized (n>=1 or until set) —
// a fresh entry with n=0/zero until matches the idle predicate and would be
// dropped by its own trim (v6.16.1 fix in verify).
// v6.16.0: entries with 1<=n<5 previously never expired - a distributed low-rate
// brute force could grow the map unboundedly. Entries idle > 10 minutes are
// dropped; trim runs above 256 entries (was 1024).
func (a *authManager) trimFailsLocked() {
	if len(a.fails) <= 256 {
		return
	}
	now := time.Now()
	for k, st := range a.fails {
		idle := st.n == 0 && !st.until.After(now)
		expired := !st.last.IsZero() && now.Sub(st.last) > 10*time.Minute
		if idle || expired {
			delete(a.fails, k)
		}
	}
}

// changePassword 修改密码并轮换会话密钥（全部旧会话立即失效）。
func (a *authManager) changePassword(newPass string) error {
	h, err := bcrypt.GenerateFromPassword([]byte(newPass), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	if err := a.store.SetSetting(settingAuthPass, string(h)); err != nil {
		return err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	secret := hex.EncodeToString(b)
	if err := a.store.SetSetting(settingAuthSecret, secret); err != nil {
		return err
	}
	a.mu.Lock()
	a.secret, _ = hex.DecodeString(secret)
	a.failsMu.Lock()
	a.fails = make(map[string]*ipFail)
	a.failsMu.Unlock()
	a.mu.Unlock()
	// 改密后首次密码透出键必然过时（若尚未被读取），一并清除。
	a.clearPendingPassword()
	return nil
}

// sign 计算 unix 时间戳的会话签名（并发读走 RLock）。
func (a *authManager) sign(ts int64) string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	mac := hmac.New(sha256.New, a.secret)
	fmt.Fprintf(mac, "zichan-session:%d", ts)
	return hex.EncodeToString(mac.Sum(nil))
}

// token 签发 "<时间戳>:<签名>" 形态的会话令牌。
func (a *authManager) token(ts int64) string {
	return fmt.Sprintf("%d:%s", ts, a.sign(ts))
}

// checkToken 校验会话令牌（签名 + 有效期）。
func (a *authManager) checkToken(tok string) bool {
	parts := strings.SplitN(tok, ":", 2)
	if len(parts) != 2 {
		return false
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	t := time.Unix(ts, 0)
	if time.Since(t) > sessionTTL || t.After(time.Now().Add(time.Minute)) {
		return false
	}
	return hmac.Equal([]byte(a.sign(ts)), []byte(parts[1]))
}

// cookie 签发当前时刻的会话 Cookie。v6.13.3：HTTPS 访问（r.TLS != nil）时
// 加 Secure 标记，会话令牌不再随明文 HTTP 请求外泄；HTTP 本地部署不受影响。
func (a *authManager) cookie(r *http.Request) *http.Cookie {
	return &http.Cookie{
		Name:     sessionCookie,
		Value:    a.token(time.Now().Unix()),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r != nil && r.TLS != nil,
		MaxAge:   int(sessionTTL.Seconds()),
	}
}

// validRequest 校验请求 Cookie 中的会话令牌。
func (a *authManager) validRequest(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err == nil && c.Value != "" {
		return a.checkToken(c.Value)
	}
	// v6.12.0 API Token：程序化调用（CI/脚本）用 X-API-Token 头替代会话 Cookie，
	// Token 在设置页 api_token 配置（空 = 禁用）。hmac.Equal 防时序侧信道。
	if h := r.Header.Get("X-API-Token"); h != "" {
		if tok, ok := a.apiTokenCached(); ok && tok != "" && hmac.Equal([]byte(h), []byte(tok)) {
			return true
		}
	}
	return false
}

// apiTokenCached 读 API Token 设置（60s 缓存，避免每请求查库）。
func (a *authManager) apiTokenCached() (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if time.Since(a.apiTokenAt) < time.Minute {
		return a.apiToken, true
	}
	tok, _ := a.store.GetSetting(settingAPIToken)
	a.apiToken = strings.TrimSpace(tok)
	a.apiTokenAt = time.Now()
	return a.apiToken, true
}

// allowPath 无需登录即可访问的路径：登录页、静态样式/脚本、登录/登出接口。
// 静态资源（style.css / app.js / detail.js / projects.js / diff.js）不含敏感信息
// 且需保证页面可整体加载，统一放行。
// 教训（v5.5.1）：新增 embed 静态资源必须同步加入白名单，否则匿名请求被 302 成
// 登录页 HTML。v6.6.1 补齐 detail.js / projects.js（v6 漏配：会话过期后停留在
// SPA 内刷新，这两个脚本被 302 成 HTML → JS 语法错误、页面假死）。
func allowPath(p string) bool {
	switch p {
	case "/login", "/style.css", "/app.js", "/detail.js", "/projects.js", "/diff.js", "/favicon.ico",
		"/api/auth/login", "/api/auth/logout", "/api/auth/first-password":
		return true
	}
	return false
}

// authMiddleware 登录门禁：未登录时 API 返回 401 JSON、页面 302 到 /login。
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// v6.17.0: /metrics 支持 ?token=<api_token>（Prometheus scrape 配置
		// 惯用 URL 传参）；仅限该路径，token 错误仍按未认证处理。
		if r.URL.Path == "/metrics" {
			if q := r.URL.Query().Get("token"); q != "" {
				if tok, ok := s.Auth.apiTokenCached(); ok && tok != "" && hmac.Equal([]byte(q), []byte(tok)) {
					next.ServeHTTP(w, r)
					return
				}
			}
		}
		if allowPath(r.URL.Path) || s.Auth == nil || s.Auth.validRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeErr(w, http.StatusUnauthorized, "未登录或会话已过期")
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	})
}

// handleLoginPage GET /login —— 登录页（已登录则直接跳主页）。
func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if s.Auth != nil && s.Auth.validRequest(r) {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(loginPage)
}

// handleLogin POST /api/auth/login  body: {"password": "..."}
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.Auth == nil {
		writeErr(w, 500, "认证模块不可用")
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON: "+err.Error())
		return
	}
	ok, msg := s.Auth.verify(body.Password, clientIP(r))
	if !ok {
		writeErr(w, 401, msg)
		return
	}
	// 登录成功：首次密码已完成使命，清除网页透出键（幂等）。
	s.Auth.clearPendingPassword()
	http.SetCookie(w, s.Auth.cookie(r))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// clearPendingPassword 清除首次密码透出键（成功登录 / 修改密码后调用；幂等）。
func (a *authManager) clearPendingPassword() {
	_ = a.store.DeleteSetting(settingAuthPend)
}

// handleFirstPassword GET /api/auth/first-password —— 首次启动密码的网页透出通道。
// 匿名可访问（登录页脚本调用）；仅当 auth_pending_pass 存在时返回明文并**立即删除**
// （一次性展示：刷新页面不再出现，登录成功也会清除）。正常改过密码的实例该键不存在，
// 返回 ok=false，前端静默处理。
func (s *Server) handleFirstPassword(w http.ResponseWriter, r *http.Request) {
	if s.Auth == nil {
		writeJSON(w, 200, map[string]bool{"ok": false})
		return
	}
	a := s.Auth
	a.mu.Lock()
	pw, err := a.store.GetSetting(settingAuthPend)
	if err == nil && pw != "" {
		_ = a.store.DeleteSetting(settingAuthPend)
	}
	a.mu.Unlock()
	if pw == "" {
		writeJSON(w, 200, map[string]bool{"ok": false})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "password": pw})
}

// handleLogout POST /api/auth/logout —— 清除会话 Cookie（服务端令牌按时间自然过期）。
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	// 清除会话 Cookie（服务端令牌按时间自然过期）。Secure 与签发口径一致（HTTPS 会话）。
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: r.TLS != nil,
	})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleChangePassword POST /api/auth/password  body: {"old": "...", "new": "..."}
// 修改成功后轮换会话密钥：其他已登录会话全部失效，当前请求换发新 Cookie。
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if s.Auth == nil {
		writeErr(w, 500, "认证模块不可用")
		return
	}
	var body struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON: "+err.Error())
		return
	}
	if len(body.New) < 8 || len(body.New) > 128 {
		writeErr(w, 400, "新密码长度需在 8~128 位之间")
		return
	}
	if ok, msg := s.Auth.verify(body.Old, clientIP(r)); !ok {
		writeErr(w, 401, "当前密码校验失败: "+msg)
		return
	}
	if err := s.Auth.changePassword(body.New); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	http.SetCookie(w, s.Auth.cookie(r))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// clientIP extracts the host part of r.RemoteAddr (v6.16.0, per-IP lockout).
func clientIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}
