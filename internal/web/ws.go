package web

import (
	"net/http"
	"time"

	"github.com/gorilla/websocket"
	"zichan/internal/notify"
)

// upgrader WebSocket 协议升级器。
var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 4096,
	// 同源部署（静态页内嵌），CSRF 风险有限；放行所有来源以便本机调试。
	CheckOrigin: func(r *http.Request) bool { return true },
}

// handleWS GET /api/ws：实时进度推送（日志 / 资产变动事件 / 扫描状态）。
func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return // Upgrade 已写入错误响应
	}
	defer conn.Close()

	ch := notify.Subscribe()
	defer notify.Unsubscribe(ch)

	// 读侧：仅消费控制帧（ping/pong/close），不处理业务消息；
	// 读超时/断开即关闭连接并结束读循环。
	go func() {
		conn.SetReadLimit(1024)
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		conn.SetPongHandler(func(string) error {
			return conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		})
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				_ = conn.Close()
				return
			}
		}
	}()

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	keepalive := func() bool {
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return conn.WriteMessage(websocket.PingMessage, nil) == nil
	}

	for {
		select {
		case m, ok := <-ch:
			if !ok {
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteJSON(m); err != nil {
				return
			}
		case <-ticker.C:
			if !keepalive() {
				return
			}
		case <-r.Context().Done():
			return
		}
	}
}
