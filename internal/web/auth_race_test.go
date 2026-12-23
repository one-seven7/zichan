package web

// auth_race_test.go — v6.16.0 per-IP 登录失败锁定回归测试：
// 失败计数从进程全局改为按 IP 隔离（原先任意来源 5 次错密码即可把唯一账户
// 锁死）。50 goroutine 打 10 个 IP + 5 个正确密码 goroutine 并发 verify，
// -race 下验证：锁定不变量、正确密码不受陌生人影响、fails map 惰性清理。

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zichan/internal/store"
)

// newWebTestStore 打开临时 SQLite（%TEMP% 下，测试结束自动清理），并预置
// auth_pass，避免 newAuthManager 首启生成随机密码并打印横幅。
func newWebTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "web_test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	h, err := bcrypt.GenerateFromPassword([]byte("init-pass-123"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	if err := st.SetSetting(settingAuthPass, string(h)); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	return st
}

// TestAuthVerifyPerIPRace 并发验证锁定逻辑。
func TestAuthVerifyPerIPRace(t *testing.T) {
	st := newWebTestStore(t)
	a, err := newAuthManager(st, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("newAuthManager: %v", err)
	}
	const goodPass = "correct-horse-42"
	if err := a.changePassword(goodPass); err != nil {
		t.Fatalf("changePassword: %v", err)
	}

	// ---- 阶段 1：50 个错误密码 goroutine 打 10 个 IP，5 个正确密码 goroutine ----
	const (
		nIPs  = 10
		nBad  = 50
		nGood = 5
	)
	var (
		wg       sync.WaitGroup
		lockMsgs [nIPs]int32 // “已锁定/锁定 60 秒”计数
		failMsgs [nIPs]int32 // “剩余 N 次尝试”倒计时计数
	)
	for g := 0; g < nBad; g++ {
		idx := g % nIPs
		ip := fmt.Sprintf("10.0.0.%d", idx)
		wg.Add(1)
		go func(ip string, idx int) {
			defer wg.Done()
			ok, msg := a.verify("wrong-password", ip)
			if ok {
				t.Errorf("错误密码被接受: ip=%s", ip)
				return
			}
			if strings.Contains(msg, "锁定") {
				atomic.AddInt32(&lockMsgs[idx], 1)
			} else if strings.Contains(msg, "剩余") {
				atomic.AddInt32(&failMsgs[idx], 1)
			} else {
				t.Errorf("意外消息: ip=%s msg=%q", ip, msg)
			}
		}(ip, idx)
	}
	// 正确密码 goroutine 用独立 IP：陌生人的失败不得影响正确登录。
	for g := 0; g < nGood; g++ {
		ip := fmt.Sprintf("192.168.50.%d", g)
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			if ok, msg := a.verify(goodPass, ip); !ok {
				t.Errorf("正确密码被拒绝: ip=%s msg=%q", ip, msg)
			}
		}(ip)
	}
	wg.Wait()

	// 锁定不变量：同一 IP 在进入 60s 锁定前，倒计时消息最多出现
	// maxLoginFails-1 次；之后一律返回锁定提示。全局计数时代该不变量不成立。
	for i := 0; i < nIPs; i++ {
		if n := failMsgs[i]; n > maxLoginFails-1 {
			t.Errorf("ip 10.0.0.%d: 倒计时消息 %d 次, want <= %d（per-IP 锁定未隔离）", i, n, maxLoginFails-1)
		}
		if lockMsgs[i] == 0 {
			t.Errorf("ip 10.0.0.%d: 25 个错误密码竟未触发锁定", i)
		}
	}

	// ---- 阶段 2：fails map 惰性清理（trimFailsLocked） ----
	// 直接填充 300 条 11 分钟前的陈旧条目 + 1 条锁定中 + 1 条活跃，
	// 再用新 IP 触发一次 verify（新条目创建时运行 trim）。
	a.failsMu.Lock()
	now := time.Now()
	pre := len(a.fails)
	for i := 0; i < 300; i++ {
		a.fails[fmt.Sprintf("172.16.%d.%d", i/250, i%250)] = &ipFail{n: 1, last: now.Add(-11 * time.Minute)}
	}
	a.fails["198.51.100.7"] = &ipFail{n: 0, until: now.Add(30 * time.Second), last: now} // 锁定中：必须保留
	a.fails["198.51.100.8"] = &ipFail{n: 3, last: now}                                   // 活跃：必须保留
	a.failsMu.Unlock()

	if ok, msg := a.verify("totally-wrong", "203.0.113.9"); ok || msg == "" {
		t.Fatalf("意外 verify 结果 ok=%v msg=%q", ok, msg)
	}

	a.failsMu.Lock()
	size := len(a.fails)
	_, lockedKept := a.fails["198.51.100.7"]
	_, activeKept := a.fails["198.51.100.8"]
	_, freshKept := a.fails["203.0.113.9"]
	staleGone := a.fails["172.16.0.0"] == nil
	a.failsMu.Unlock()

	if size > 256 {
		t.Errorf("trim 后 fails 大小 %d, want <= 256（清理未生效, pre=%d）", size, pre)
	}
	if !lockedKept || !activeKept || !freshKept {
		t.Errorf("trim 误删存活条目: locked=%v active=%v fresh=%v", lockedKept, activeKept, freshKept)
	}
	if !staleGone {
		t.Errorf("陈旧条目未被清理（idle-expiry 未生效）")
	}
}
