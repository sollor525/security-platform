package console

import (
	"strconv"

	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/reports"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// reports 注册固定模板、送审和受限下载。每个操作都必须同时满足模板数据权限和当前会话授权。
func (a *api) reports() {
	a.register("GET /api/v1/reports", "reports.export", "reports.list", "domain", func(r request) (any, error) {
		return reports.List(r, r.tx, r.scope, r.query.Get("domain"))
	})
	a.register("POST /api/v1/reports", "reports.export", "reports.create", "", func(r request) (any, error) {
		var b reports.Request
		if strictjson.Decode(r.body, &b) != nil {
			return nil, access.ErrInvalid
		}
		return reports.Create(r, r.tx, r.scope, b)
	})
	a.register("GET /api/v1/reports/{id}", "reports.export", "reports.preview", "", func(r request) (any, error) {
		return reports.Preview(r, r.tx, r.scope, r.pathID)
	})
	a.register("POST /api/v1/reports/{id}", "reports.export", "reports.decide", "", func(r request) (any, error) {
		var c reports.Decision
		if strictjson.Decode(r.body, &c) != nil {
			return nil, access.ErrInvalid
		}
		return reports.Decide(r, r.tx, r.scope, r.pathID, c)
	})
	a.register("GET /api/v1/reports/{id}/download", "reports.export", "reports.download", "access_revision", func(r request) (any, error) {
		revision, err := strconv.ParseInt(r.query.Get("access_revision"), 10, 64)
		if err != nil || revision < 1 {
			return nil, access.ErrInvalid
		}
		d, err := reports.Download(r, r.tx, r.scope, r.pathID, revision)
		if err != nil {
			return nil, err
		}
		if err := access.AppendAudit(r, r.tx, r.scope.EnterpriseID, r.scope.PrincipalID, "report.download", d.ID, "success", "published"); err != nil {
			return nil, err
		}
		return d, nil
	})
}
