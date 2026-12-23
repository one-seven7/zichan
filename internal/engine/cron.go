// cron.go —— 手写 5 段式 cron 解析（v6.17.0，零第三方依赖）。
// 语法：分 时 日 月 周（0-6，0=周日）；支持 `*`、`*/N`、`N`、`N-M`、`N-M/N`、
// 逗号列表 `a,b`；空白容忍；非法表达式一律返回 false（宁可不触发）。
// 日(月) 与 周同时受限（非 `*`）时按 vixie-cron 语义取 OR。

package engine

import (
	"strconv"
	"strings"
	"time"
)

// MatchCron 判断时刻 t 是否匹配 5 段式 cron 表达式。
func MatchCron(spec string, t time.Time) bool {
	fields := strings.Fields(spec)
	if len(fields) != 5 {
		return false
	}
	mins, ok := cronField(fields[0], 0, 59)
	if !ok {
		return false
	}
	hours, ok := cronField(fields[1], 0, 23)
	if !ok {
		return false
	}
	doms, ok := cronField(fields[2], 1, 31)
	if !ok {
		return false
	}
	months, ok := cronField(fields[3], 1, 12)
	if !ok {
		return false
	}
	dows, ok := cronField(fields[4], 0, 6)
	if !ok {
		return false
	}
	if !mins[t.Minute()] || !hours[t.Hour()] || !months[int(t.Month())] {
		return false
	}
	dowHit := dows[int(t.Weekday())]
	if fields[2] != "*" && fields[4] != "*" {
		return doms[t.Day()] || dowHit // 日与周同时受限：OR（vixie 语义）
	}
	return doms[t.Day()] && dowHit
}

// cronField 解析单段 cron 字段为取值集合（键 = 允许的整数值）。
func cronField(field string, lo, hi int) (map[int]bool, bool) {
	out := map[int]bool{}
	for _, item := range strings.Split(field, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil, false
		}
		// 步进：`*/N` 或 `N-M/N`
		base, step := item, 1
		if i := strings.Index(item, "/"); i >= 0 {
			base = item[:i]
			stepStr := item[i+1:]
			n, err := strconv.Atoi(stepStr)
			if err != nil || n <= 0 {
				return nil, false
			}
			step = n
		}
		var from, to int
		if base == "*" {
			from, to = lo, hi
		} else if i := strings.Index(base, "-"); i >= 0 {
			a, err1 := strconv.Atoi(base[:i])
			b, err2 := strconv.Atoi(base[i+1:])
			if err1 != nil || err2 != nil || a > b {
				return nil, false
			}
			from, to = a, b
		} else {
			n, err := strconv.Atoi(base)
			if err != nil {
				return nil, false
			}
			if strings.Contains(item, "/") {
				from, to = n, hi // `N/N`：从 N 起步进到上限
			} else {
				from, to = n, n
			}
		}
		if from < lo || to > hi || from > to {
			return nil, false
		}
		for v := from; v <= to; v += step {
			out[v] = true
		}
	}
	return out, true
}
