// Package notify 提供进程内消息总线：引擎产生的日志与事件
// 通过 Publish 广播，WebSocket 端点 Subscribe 后推送给浏览器实时展示。
package notify

import (
	"sync"
	"time"
)

// Message 一条广播消息。
type Message struct {
	Ts      string `json:"ts"`      // 时间（HH:MM:SS）
	Kind    string `json:"kind"`    // log / event / scan
	Project string `json:"project"` // 所属项目名（可为空）
	Message string `json:"message"` // 内容
}

const (
	// KindLog 扫描过程日志。
	KindLog = "log"
	// KindEvent 资产变动事件。
	KindEvent = "event"
	// KindScan 扫描开始/结束状态。
	KindScan = "scan"
)

var (
	mu       sync.RWMutex
	subs     = map[chan Message]struct{}{}
	subLimit = 64 // 单订阅者缓冲，慢消费者丢消息不阻塞扫描
)

// Subscribe 订阅广播，返回消息通道（缓冲 64）。
func Subscribe() chan Message {
	ch := make(chan Message, subLimit)
	mu.Lock()
	subs[ch] = struct{}{}
	mu.Unlock()
	return ch
}

// Unsubscribe 取消订阅并关闭通道。
func Unsubscribe(ch chan Message) {
	mu.Lock()
	if _, ok := subs[ch]; ok {
		delete(subs, ch)
		close(ch)
	}
	mu.Unlock()
}

// Publish 向所有订阅者广播消息；通道满时丢弃（non-blocking）。
func Publish(kind, project, msg string) {
	m := Message{
		Ts:      time.Now().Format("15:04:05"),
		Kind:    kind,
		Project: project,
		Message: msg,
	}
	mu.RLock()
	defer mu.RUnlock()
	for ch := range subs {
		select {
		case ch <- m:
		default: // 慢消费者，丢弃这条，避免阻塞扫描流水线
		}
	}
}
