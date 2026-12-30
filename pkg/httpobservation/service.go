package httpobservation

import (
	"errors"
	"net/http"
	"time"
)

// response 只跟踪本次同步处理的最终状态，不缓存正文，不支持流式响应或切换协议。
type response struct {
	http.ResponseWriter             // 当前服务借用的原写入器，仅在处理期间有效。
	valid               func() bool // 首次写响应头时复核双方业务证书，过期后不再给出尝试号。
	attempt             string      // 此次处理独有的编号，只随已认证调用方的最终响应送出。
	status              int         // 已经写出的第一个最终状态，零表示尚未写出。
	err                 error       // 首次正文写入错误，应用忽略时也不把它记作完整响应。
}

// prepare 清除应用带入的同名字段。中间状态不消费本次的最终状态或尝试号。
func (w *response) prepare(code int) {
	clearHeader(w.Header())
	if code == http.StatusSwitchingProtocols {
		w.err = errors.New("切换协议的连接不能作为普通请求计量")
	} else if code >= 200 {
		w.status = code
		if w.valid() {
			w.Header().Set(attemptHeader, w.attempt)
		} else {
			w.attempt = ""
			w.Header().Set("Connection", "close")
		}
	}
}

// WriteHeader 只转交第一个最终状态，避免重复写入改变已记录的业务结果。
func (w *response) WriteHeader(code int) {
	if w.status != 0 {
		return
	}
	w.prepare(code)
	w.ResponseWriter.WriteHeader(code)
}

// Write 沿用首次正文隐含的成功状态，并保留第一次写入失败。
func (w *response) Write(b []byte) (int, error) {
	if w.status == 0 {
		// 由原写入器按首段正文判断媒体类型，不提前提交响应头。
		w.prepare(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(b)
	if w.err == nil {
		w.err = err
	}
	return n, err
}

// Handle 在已通过双向 TLS 的专用路由调用业务处理器，返回本端一份可直接交付的摘要。
// 身份不符时不调用处理器。第二个返回值报告前置校验和业务写入错误，响应完成后的证据缺口只记入 Evidence.Err。
func (p *Point) Handle(w http.ResponseWriter, r *http.Request, next http.Handler) (Evidence, error) {
	if !normal(r) || r.ProtoMajor != 1 || r.ProtoMinor != 1 || w == nil || next == nil {
		return Evidence{}, errors.New("只接受不含尾字段的普通 HTTP/1.1 业务请求及有效处理器")
	}
	now := time.Now().UTC()
	if !p.trusted(r.TLS, now) {
		return Evidence{}, ErrPeer
	}
	start := p.instant(now)
	connection, _ := r.Context().Value(connectionKey{}).(string)
	if connection == "" {
		return Evidence{}, errors.New("请给业务服务设置 httpobservation.ConnContext")
	}
	// 服务端在每次处理时独立生成新编号，不允许用户、代理、上一次调用或业务处理器指定。
	req := r.Clone(r.Context())
	clearHeader(req.Header)
	valid := func() bool { return p.trusted(r.TLS, time.Now()) }
	if !valid() {
		return Evidence{}, ErrPeer
	}
	out := &response{ResponseWriter: w, attempt: alias(), valid: valid}
	next.ServeHTTP(out, req)
	if out.err != nil {
		return Evidence{}, out.err
	}
	if out.status == 0 {
		out.WriteHeader(http.StatusOK)
	}
	if out.attempt == "" {
		return Evidence{Err: ErrPeer}, nil
	}
	return p.evidence(r.TLS, r.Method, connection, out.attempt, start, out.status), nil
}
