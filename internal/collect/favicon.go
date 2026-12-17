package collect

// favicon.go — favicon mmh3 hash（v6.7.0）：FOFA icon_hash 口径（内容 base64 后取
// signed mmh3），用于测绘平台同图标资产反查。MurmurHash3 x86_32 按公开算法规范实现。

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"strconv"
	"time"
)

// murmur3_32 MurmurHash3 x86 32bit（公开算法规范实现，seed=0）。
func murmur3_32(data []byte) int32 {
	const c1, c2 uint32 = 0xcc9e2d51, 0x1b873593
	h := uint32(0)
	nblocks := len(data) / 4
	for i := 0; i < nblocks; i++ {
		k := binary.LittleEndian.Uint32(data[i*4:])
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2
		h ^= k
		h = (h << 13) | (h >> 19)
		h = h*5 + 0xe6546b64
	}
	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2
		h ^= k1
	}
	h ^= uint32(len(data))
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return int32(h)
}

// FaviconHash 抓取 scheme://host:port/favicon.ico 并计算 FOFA 口径 icon hash
//（内容 base64 编码后取 signed mmh3，十进制串）。请求失败/空内容返回空串。
func FaviconHash(ctx context.Context, client *http.Client, scheme, displayHost, portSuffix string) string {
	u := scheme + "://" + displayHost + portSuffix + "/favicon.ico"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; zichan/1.0)")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil || len(data) == 0 {
		return ""
	}
	b64 := base64.StdEncoding.EncodeToString(data)
	return strconv.FormatInt(int64(murmur3_32([]byte(b64))), 10)
}

// faviconClient 供 favicon 抓取的短超时客户端（TLS 宽松配置与探测口径一致）。
func faviconClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
			ResponseHeaderTimeout: timeout,
		},
	}
}
