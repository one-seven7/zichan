package engine

import (
	"testing"
	"time"
)

// cronAt 构造固定时刻（本地时区）。
func cronAt(y int, mo time.Month, d, h, mi int, wd time.Weekday) time.Time {
	_ = wd // 显式参数提醒调用方核对星期，实际值由日期推导
	return time.Date(y, mo, d, h, mi, 0, 0, time.Local)
}

func TestMatchCron(t *testing.T) {
	// 2026-12-21 是周一。
	mon0830 := cronAt(2026, time.December, 21, 8, 30, time.Monday)
	mon0831 := cronAt(2026, time.December, 21, 8, 31, time.Monday)
	sat0830 := cronAt(2026, time.December, 19, 8, 30, time.Saturday)

	cases := []struct {
		spec string
		t    time.Time
		want bool
	}{
		{"* * * * *", mon0830, true},                          // 每分钟
		{"30 8 * * 1-5", mon0830, true},                       // 工作日 08:30
		{"30 8 * * 1-5", mon0831, false},                      // 错分钟
		{"30 8 * * 1-5", sat0830, false},                      // 周六不触发
		{"*/15 * * * *", cronAt(2026, 12, 21, 9, 0, time.Monday), true},
		{"*/15 * * * *", cronAt(2026, 12, 21, 9, 15, time.Monday), true},
		{"*/15 * * * *", cronAt(2026, 12, 21, 9, 7, time.Monday), false},
		{"0 9,12,17 * * 1-5", cronAt(2026, 12, 21, 12, 0, time.Monday), true},
		{"0 9,12,17 * * 1-5", cronAt(2026, 12, 21, 13, 0, time.Monday), false},
		{"0 9 1 * *", cronAt(2026, 12, 21, 9, 0, time.Monday), false},  // 日不匹配（21≠1）
		{"0 9 1 * *", cronAt(2026, 12, 1, 9, 0, time.Tuesday), true},   // 日匹配
		{"  30   8  *  * 1-5  ", mon0830, true},                        // 空白容忍
		{"60 * * * *", mon0830, false},                                 // 分钟越界
		{"* * * * 7", mon0830, false},                                  // 周越界（0-6）
		{"bad spec", mon0830, false},                                   // 段数错误
		{"a b c d e", mon0830, false},                                  // 非数字
		{"0 8-17/4 * * *", cronAt(2026, 12, 21, 12, 0, time.Monday), true},  // 范围步进 8,12,16
		{"0 8-17/4 * * *", cronAt(2026, 12, 21, 14, 0, time.Monday), false}, // 14 不在 8/12/16
	}
	for _, c := range cases {
		if got := MatchCron(c.spec, c.t); got != c.want {
			t.Errorf("MatchCron(%q, %s) = %v, want %v", c.spec, c.t.Format("2006-01-02 15:04 Mon"), got, c.want)
		}
	}
}
