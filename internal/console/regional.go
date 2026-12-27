package console

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/connectors"
	"github.com/sollor525/security-platform/internal/regional"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// MachineRoutes 只挂载到双向证书入口。产品和采集器各自核验证书、已登记的身份类别、范围和当前许可。
func MachineRoutes(pool *pgxpool.Pool) http.Handler {
	routes := http.NewServeMux()
	products := connectors.Handler(pool)
	routes.Handle("/integration/v1/", products)
	routes.Handle("/integration/v2/", products)
	routes.HandleFunc("POST /integration/v1/regional", func(w http.ResponseWriter, r *http.Request) {
		identity, err := connectors.Fingerprint(r)
		if err != nil {
			failure(w, err)
			return
		}
		body, readErr := readBody(r, 1<<20)
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		var result []byte
		err = access.WithSource(ctx, pool, identity, "collector", "regional.accept", func(tx pgx.Tx, s access.Source) error {
			if readErr != nil {
				return readErr
			}
			var batch regional.Batch
			if r.URL.RawQuery != "" || strictjson.Decode(body, &batch) != nil {
				return access.ErrInvalid
			}
			receipt, err := regional.Accept(ctx, tx, s, batch)
			if err != nil {
				return err
			}
			result, err = json.Marshal(receipt)
			return err
		})
		if err != nil {
			failure(w, err)
			return
		}
		respond(w, 200, "application/json", result)
	})
	return routes
}

// readRegional 批量读取当前可见域的采样摘要和告警，不接收浏览器提供的设备地址或采集命令。
func readRegional(r request) (any, error) {
	return regional.Read(r, r.tx, r.scope, r.query.Get("domain"))
}
