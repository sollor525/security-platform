package analysisdb

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const maxReply = 32 << 20 // 限制分析明细和中间结果合计最多 32 MiB。

var (
	ErrBudget   = errors.New("分析资料超出单次处理上限")
	errSchema   = errors.New("ClickHouse 分析表的列、引擎或排序不符，请核对目标库和程序版本")
	ErrMismatch = errors.New("分析版本与发布清单不符")
	errReply    = errors.New("ClickHouse 未返回约定的完整结果")
)

// Client 可由一类任务并发复用。调用方为维护、写入和人员查询分别配置身份并负责关闭。
type Client struct {
	endpoint string       // 校验后的本机回环地址，不含凭据和查询条件。
	user     string       // 本次运行身份，只在请求头内发送。
	password string       // 本机运行凭据，不记录在错误中。
	http     *http.Client // 限制连接数、重定向、响应头和单次请求时间。
}

// New 仅接受明确的数字回环地址和端口。连接在首次请求时建立，配置失败时不保留凭据。
func New(endpoint, user, password string) (*Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || u.RawPath != "" ||
		u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.ForceQuery || strings.Contains(endpoint, "#") {
		return nil, errors.New("ClickHouse 地址只允许带端口的本机 HTTP 或 HTTPS 根地址")
	}
	addr, err := netip.ParseAddrPort(u.Host)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() == 0 {
		return nil, errors.New("ClickHouse 需要明确的数字回环地址和非零端口")
	}
	if !validID(user) || strings.Contains(user, ":") || !utf8.ValidString(password) ||
		len(password) > 4096 || strings.ContainsAny(password, "\x00\r\n") {
		return nil, errors.New("ClickHouse 运行身份或凭据格式无效")
	}

	// 不继承环境代理，不跟随重定向，杜绝将本机数据和运行凭据转交给其他站点。
	transport := &http.Transport{
		DialContext:     (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		MaxConnsPerHost: 4, MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second,
		MaxResponseHeaderBytes: 64 << 10, DisableCompression: true,
		TLSHandshakeTimeout: 3 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS13},
	}
	return &Client{endpoint: u.Scheme + "://" + addr.String() + "/", user: user, password: password,
		http: &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: rejectRedirect}}, nil
}

// rejectRedirect 把跳转响应交给状态码检查，禁止自动向其他地址发起请求。
func rejectRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// Close 释放本客户端的空闲连接，进行中的请求仍受调用方上下文和请求时限约束。
func (c *Client) Close() { c.http.CloseIdleConnections() }

// requestError 隔离包含查询参数的原始网络错误，仅公开标准化错误与数字状态。
type requestError struct {
	status int   // HTTP 状态码，未收到响应时为零。
	code   int   // ClickHouse 数字错误码，无法确认时为零。
	cause  error // 只用于校验超时与取消等错误类别。
}

// Error 给出不带地址、凭据、业务内容及数据库正文的可报告原因。
func (e *requestError) Error() string {
	switch {
	case errors.Is(e.cause, context.DeadlineExceeded):
		return "ClickHouse 请求超时"
	case errors.Is(e.cause, context.Canceled):
		return "ClickHouse 请求已取消"
	case e.status != 0:
		return fmt.Sprintf("ClickHouse 请求失败，HTTP %d，数据库错误码 %d", e.status, e.code)
	default:
		return "ClickHouse 连接或读取失败"
	}
}

// Unwrap 保留失败原因，仅供 errors.Is 和 errors.As 判断。
func (e *requestError) Unwrap() error { return e.cause }

// classify 只将查询本身超时及已经核实的数据库资源错误归为超限。网络中断、取消和未知码仍按原故障上报。
// 保留数字错误码与底层原因，避免界面和命令行各自根据错误正文猜测。
func (e *requestError) classify(ctx context.Context, query bool) error {
	if !query {
		return e
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errors.Join(ErrBudget, e)
	}
	switch e.code {
	case 158, 307, 396: // 读取行数、读取字节数、结果行数或字节数超过限制。
		return errors.Join(ErrBudget, e)
	case 159, 241: // 执行时间或内存超过限制。
		return errors.Join(ErrBudget, e)
	}
	return e
}

// SafeError 仅返回本包确认不含业务参数、地址和凭据的错误说明。未知错误交给上层统一处理。
func SafeError(err error) string {
	var req *requestError
	if errors.As(err, &req) {
		return req.Error()
	}
	for _, known := range []error{errReply, errSchema, ErrBudget, ErrMismatch} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return ""
}

// request 只发送下层固定语句，绑定参数与凭据分开。超时、响应不完整和预算超限均不能当作零结果。
func (c *Client) request(ctx context.Context, body []byte, params url.Values, query bool) ([]byte, error) {
	if params == nil {
		params = make(url.Values)
	}
	// 等整条命令结束再发回状态码。错误正文可能包含业务参数，不能向外回显。
	params.Set("wait_end_of_query", "1")
	params.Set("max_threads", "2")
	params.Set("max_memory_usage", "1073741824")
	params.Set("max_execution_time", "10")
	limit := int64(4096)
	if query {
		params.Set("max_execution_time", "6")
		params.Set("max_rows_to_read", "524288")
		params.Set("max_bytes_to_read", "536870912")
		params.Set("max_result_rows", "1")
		params.Set("max_result_bytes", strconv.Itoa(maxReply))
		params.Set("read_overflow_mode", "throw")
		params.Set("result_overflow_mode", "throw")
		params.Set("output_format_json_quote_64bit_integers", "0")
		limit = maxReply
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"?"+params.Encode(), bytes.NewReader(body))
	if err != nil {
		return nil, &requestError{cause: err}
	}
	req.SetBasicAuth(c.user, c.password)
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, (&requestError{cause: err}).classify(ctx, query)
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	bodyErr := errors.Join(readErr, resp.Body.Close())
	// 即使响应正文中途截断，已经收到的拒绝状态仍然有效，不能当作写入确认丢失。
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-ClickHouse-Exception-Code") != "" {
		code, err := strconv.ParseUint(resp.Header.Get("X-ClickHouse-Exception-Code"), 10, 16)
		if err != nil {
			code = 0
		}
		return nil, (&requestError{status: resp.StatusCode, code: int(code), cause: bodyErr}).classify(ctx, query)
	}
	if bodyErr != nil {
		return nil, (&requestError{cause: bodyErr}).classify(ctx, query)
	}
	if int64(len(data)) > limit {
		return nil, ErrBudget
	}
	data = bytes.TrimSpace(data)
	if query != (len(data) > 0) {
		return nil, errReply
	}
	return data, nil
}
