package connectors

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
)

const syncRoute = "PUT /integration/v2/sync-status" // 只读观察点同步进度入口，不接收业务明细。

// fault 是外部可见的错误。只含固定代码和当前请求的随机号，不能记录认证材料或事件正文。
type fault struct {
	Code      string `json:"code"`       // 机器可判别的固定错误代码。
	RequestID string `json:"request_id"` // 此次失败的定位号。
	Retryable bool   `json:"retryable"`  // 仅容量限制或暂时不可用时允许重试。
}

// failure 将受限错误翻译为固定的协议结果。旧同步序号和旧声明均须核对修订，提交错误视为结果待核实。
func failure(err error, action string) (int, string) {
	switch {
	case errors.Is(err, errMedia):
		return 415, "unsupported_media"
	case errors.Is(err, errLarge):
		return 413, "body_too_large"
	case errors.Is(err, errFormat):
		return 400, "invalid_json"
	case errors.Is(err, access.ErrInvalid):
		return 422, "invalid_fields"
	case errors.Is(err, access.ErrUnauthenticated):
		return 401, "identity_invalid"
	case errors.Is(err, access.ErrForbidden):
		return 403, "not_permitted"
	case errors.Is(err, errMissing):
		return 404, "receipt_unavailable"
	case errors.Is(err, access.ErrConflict):
		if errors.Is(err, errAnalysisRevision) || action == "connector.negotiate" || action == "analysis.negotiate" || action == "analysis.sync" {
			return 409, "revision_conflict"
		}
		return 409, "event_conflict"
	case errors.Is(err, ErrExpired):
		return 410, "replay_expired"
	case errors.Is(err, errQuota):
		return 429, "source_limit"
	default:
		return 503, "storage_unavailable"
	}
}

// Fingerprint 只接受监听端已核实的客户端证书链。长连接每次请求重新核对有效期，不信任转发头。
func Fingerprint(r *http.Request) (string, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", access.ErrUnauthenticated
	}
	leaf := r.TLS.PeerCertificates[0]
	now := time.Now()
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) == 0 || !chain[0].Equal(leaf) {
			continue
		}
		valid := true
		for _, cert := range chain {
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				valid = false
				break
			}
		}
		if valid {
			digest := sha256.Sum256(leaf.Raw)
			return hex.EncodeToString(digest[:]), nil
		}
	}
	return "", access.ErrUnauthenticated
}

// readBody 在占用数据库连接前限制请求字节数，同步状态最多 4 KiB。禁止压缩、其他编码和 URL 参数。
func readBody(r *http.Request) ([]byte, error) {
	if r.URL.RawQuery != "" {
		return nil, access.ErrInvalid
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if r.ContentLength != 0 {
			return nil, access.ErrInvalid
		}
		return nil, nil
	}
	typ, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		return nil, errMedia
	}
	for k, v := range params {
		if k != "charset" || !strings.EqualFold(v, "utf-8") {
			return nil, errMedia
		}
	}
	limit := int64(maxBody)
	if r.Pattern == syncRoute {
		limit = 4096
	}
	if r.ContentLength > limit {
		return nil, errLarge
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, errFormat
	}
	if int64(len(raw)) > limit {
		return nil, errLarge
	}
	return raw, nil
}

// Handler 只注册产品入口，同步进度也须经独立的双向 TLS 监听和网络超时，管理会话不能用于此入口。
func Handler(pool *pgxpool.Pool) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("PUT /integration/v1/capabilities", endpoint(pool, "connector.negotiate"))
	mux.Handle("POST /integration/v1/events", endpoint(pool, "connector.accept"))
	mux.Handle("GET /integration/v1/receipts/{receipt}", endpoint(pool, "connector.receipt"))
	mux.Handle("PUT /integration/v2/capabilities", endpoint(pool, "analysis.negotiate"))
	mux.Handle(syncRoute, endpoint(pool, "analysis.sync"))
	mux.Handle("POST /integration/v2/events", endpoint(pool, "analysis.accept"))
	mux.Handle("GET /integration/v2/receipts/{receipt}", endpoint(pool, "analysis.receipt"))
	return mux
}

// endpoint 在本次授权事务内执行受限操作。回执和同步状态都必须等授权复核、审计和提交完成再发送。
func endpoint(pool *pgxpool.Pool, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		status := http.StatusOK
		var reply any
		identity, err := Fingerprint(r)
		if err == nil {
			raw, inputErr := readBody(r)
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			err = access.WithSource(ctx, pool, identity, "product", action, func(tx pgx.Tx, s access.Source) error {
				if inputErr != nil {
					return inputErr
				}
				var problem error
				switch action {
				case "connector.negotiate":
					reply, problem = negotiate(ctx, tx, s, raw)
				case "connector.accept":
					e, err := parseEvent(raw)
					if err != nil {
						return err
					}
					if err = lockSource(ctx, tx, s.EnterpriseID, s.ID); err != nil {
						return err
					}
					var first bool
					reply, first, problem = accept(ctx, tx, s, e, raw)
					if first {
						status = http.StatusCreated
					}
				case "analysis.accept", "analysis.negotiate", "analysis.receipt", "analysis.sync":
					var first bool
					reply, first, problem = analysisRequest(ctx, tx, s, action, r.PathValue("receipt"), raw,
						r.Header.Values("X-SP-Policy-Revision"))
					if first {
						status = http.StatusCreated
					}
				case "connector.receipt":
					reply, problem = getReceipt(ctx, tx, s, r.PathValue("receipt"))
				default:
					panic("未注册的产品操作")
				}
				return problem
			})
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err != nil {
			code, reason := failure(err, action)
			status = code
			issue := fault{reason, "rq-" + rand.Text(), code == 429 || code == 503}
			reply = issue
			if issue.Retryable {
				w.Header().Set("Retry-After", "1")
			}
			log.Printf("产品请求 %s 未完成，原因 %s", issue.RequestID, issue.Code)
		}
		w.WriteHeader(status)
		if err := json.NewEncoder(w).Encode(reply); err != nil {
			log.Printf("写入产品响应失败，来源应按原键核对，错误类型 %T", err)
		}
	}
}
