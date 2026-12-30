package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sollor525/security-platform/internal/regional"
	"github.com/sollor525/security-platform/internal/strictjson"
)

const (
	yangJSON  = "application/yang-data+json" // RESTCONF 只接受已批准的 YANG JSON 表示。
	restLimit = 16 << 10                     // 每次仅读一条模型、时刻或指定端口记录，单响应上限 16 KiB。
)

// moduleReply 仅接收获准模块的三个识别字段。若设备报告改动标准定义的 deviation，拒绝本次读取。
type moduleReply struct {
	Modules []struct {
		Name      string `json:"name"`      // 已实现的标准模块。
		Revision  string `json:"revision"`  // 对应的 YANG 修订日期。
		Namespace string `json:"namespace"` // 该模块唯一的标准命名空间。
	} `json:"ietf-yang-library:module"` // 只能返回明确请求的一个模块。
}

// portReply 以设备接口名和接口序号共同核对归属。状态和计数必须分次按批准范围读取。
type portReply struct {
	Ports []struct {
		Name       string            `json:"name"`        // 原设备名，仅在本地比对。
		Index      int32             `json:"if-index"`    // 已核实的正整数接口序号。
		Oper       string            `json:"oper-status"` // 只在读取运行状态时提供。
		Statistics map[string]string `json:"statistics"`  // 仅本方向 64 位累计字节和最近一次计数不连续时刻。
	} `json:"ietf-interfaces:interface"` // 指定一个接口，只接受一条。
}

// restFailure 将通信失败限制在已定义的缺口中，不写出响应正文、证书、设备地址或未核准的字段。
func restFailure(err error) string {
	var verification *tls.CertificateVerificationError
	var timeout net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.Is(err, errNoClientAuth), errors.Is(err, errServerIdentity), errors.As(err, &verification):
		return "auth_failed"
	case errors.Is(err, errPermitChanged), errors.Is(err, context.Canceled):
		return "interrupted"
	default:
		return "unreachable"
	}
}

// get 只执行固定模型读取。服务端不能要求改用其他地址、追加下一页或放宽字段，出错后调用者丢弃整个目标。
func (t pollTask) get(ctx context.Context, path string, value any, allowed func() bool) string {
	if !allowed() || ctx.Err() != nil {
		return "interrupted"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+t.address+"/restconf/data/"+path, nil)
	if err != nil {
		return "unsupported"
	}
	req.Header.Set("Accept", yangJSON)
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := t.client(req, allowed)
	if err != nil {
		return restFailure(err)
	}
	status := readREST(resp, value)
	if err := resp.Body.Close(); err != nil && status == "ok" {
		return "partial"
	}
	return status
}

// readREST 区分无权、设备不支持、临时故障及不完整响应。失败时不沿用上一次数值，也不推断端口关闭。
func readREST(resp *http.Response, value any) string {
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return "auth_failed"
	case http.StatusForbidden:
		return "denied"
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotAcceptable, http.StatusNotImplemented:
		return "unsupported"
	case http.StatusPartialContent:
		return "pagination_failed"
	default:
		// 收到明确的暂停要求时本轮不再请求，避免过载时持续重试。
		if resp.StatusCode >= 500 && resp.Header.Get("Retry-After") == "" {
			return "unreachable"
		}
		return "partial"
	}
	if len(resp.Header.Values("Link")) != 0 || len(resp.Header.Values("Content-Range")) != 0 {
		return "pagination_failed"
	}
	media, params, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != yangJSON || len(resp.Header.Values("Content-Type")) != 1 || resp.ContentLength > restLimit ||
		resp.Header.Get("Content-Encoding") != "" || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		return "partial"
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, restLimit+1))
	if err != nil || len(body) > restLimit || strictjson.Decode(body, value) != nil {
		return "partial"
	}
	return "ok"
}

// module 仅核对此前批准的模块集中的一项标准定义。不枚举其他模块，不按照响应扩充查询范围。
func (t pollTask) module(ctx context.Context, name, revision string, allowed func() bool) string {
	var reply moduleReply
	path := "ietf-yang-library:yang-library/module-set=" + t.moduleSet + "/module=" + name + "?fields=name%3Brevision%3Bnamespace%3Bdeviation"
	if status := t.get(ctx, path, &reply, allowed); status != "ok" {
		return status
	}
	if len(reply.Modules) != 1 || reply.Modules[0].Name != name || reply.Modules[0].Revision != revision ||
		reply.Modules[0].Namespace != "urn:ietf:params:xml:ns:yang:"+name {
		return "unsupported"
	}
	return "ok"
}

// Go 时间解析器会省略第十位小数后的部分，也能接受不规范的偏移，先核对时刻的精度与时区范围。
var deviceTimestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

// deviceTime 只接受有明确时区、不超过纳秒精度的绝对时刻。未知偏移及模糊时间不能判断计数连续。
func deviceTime(raw string) (time.Time, bool) {
	if strings.HasSuffix(raw, "-00:00") || !deviceTimestamp.MatchString(raw) {
		return time.Time{}, false
	}
	v, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil || v.Year() < 1970 || v.After(time.Now()) {
		return time.Time{}, false
	}
	return v.UTC(), true
}

// boot 读取系统启动时刻，缺失或不能核实时不允许用采集时刻代替。
func (t pollTask) boot(ctx context.Context, allowed func() bool) (time.Time, string) {
	var reply struct {
		Boot string `json:"ietf-system:boot-datetime"` // 设备当前启动时刻，只把稳定摘要送入区域队列。
	}
	if status := t.get(ctx, "ietf-system:system-state/clock/boot-datetime", &reply, allowed); status != "ok" {
		return time.Time{}, status
	}
	v, ok := deviceTime(reply.Boot)
	if !ok {
		return time.Time{}, "unknown_time"
	}
	return v, "ok"
}

// readPort 按接口名及批准的一个指标读取运行资料。任一响应异常均不返回可用数值。
func (t pollTask) readPort(ctx context.Context, allowed func() bool) (portReply, string) {
	fields := "name;if-index;oper-status"
	if t.item.Metric == "counter" {
		fields = "name;if-index;statistics(discontinuity-time;" + t.item.Direction + "-octets)"
	}
	path := "ietf-interfaces:interfaces/interface=" + url.PathEscape(t.port.Name) + "?content=nonconfig&fields=" + url.QueryEscape(fields)
	var reply portReply
	if status := t.get(ctx, path, &reply, allowed); status != "ok" {
		return portReply{}, status
	}
	if len(reply.Ports) != 1 || reply.Ports[0].Name != t.port.Name || reply.Ports[0].Index != t.port.Index {
		return portReply{}, "partial"
	}
	return reply, "ok"
}

// sampleREST 一次尝试只给当前项填值。计数读取前后需处在同次设备启动内，且本次复位时刻可核实。
func (t pollTask) sampleREST(ctx context.Context, allowed func() bool, previous string, r *regional.Reading) (string, string) {
	if status := t.module(ctx, "ietf-interfaces", "2018-02-20", allowed); status != "ok" {
		return status, ""
	}
	var boot time.Time
	var status string
	if t.item.Metric == "counter" {
		if status := t.module(ctx, "ietf-system", "2014-08-06", allowed); status != "ok" {
			return status, ""
		}
		if boot, status = t.boot(ctx, allowed); status != "ok" {
			return status, ""
		}
	}
	reply, status := t.readPort(ctx, allowed)
	if status != "ok" {
		return status, ""
	}
	port := reply.Ports[0]
	if t.item.Metric == "link" {
		if port.Statistics != nil {
			return "partial", ""
		}
		switch port.Oper {
		case "up", "down", "unknown":
			r.State = port.Oper
		case "testing", "dormant", "not-present", "lower-layer-down":
			// 这些运行状态没有等价的三态表示，尤其不能据此断言本端物理链路断开。
			r.State = "unknown"
		default:
			return "partial", ""
		}
		return "ok", ""
	}
	raw := port.Statistics[t.item.Direction+"-octets"]
	octets, err := strconv.ParseUint(raw, 10, 64)
	if port.Oper != "" || len(port.Statistics) != 2 || err != nil || strconv.FormatUint(octets, 10) != raw {
		return "partial", ""
	}
	reset, ok := deviceTime(port.Statistics["discontinuity-time"])
	if !ok || reset.Before(boot) {
		return "unknown_time", ""
	}
	again, status := t.boot(ctx, allowed)
	if status != "ok" {
		return status, ""
	}
	if !again.Equal(boot) {
		return "sync_lost", ""
	}
	// 复位与整机重启分开表示。上一轮有缺口时从原始读数重新建立基准。
	bootID := fmt.Sprintf("%x", sha256.Sum256([]byte(boot.Format(time.RFC3339Nano))))
	epoch := fmt.Sprintf("%x", sha256.Sum256([]byte(bootID+"|"+reset.Format(time.RFC3339Nano))))
	continuity := "unknown"
	if previous == epoch {
		continuity = "continuous"
	} else if previous != "" {
		continuity = "reset"
	}
	r.Counter = &regional.Counter{Boot: bootID, Width: 64, Bytes: &octets, Continuity: continuity}
	return "ok", epoch
}
