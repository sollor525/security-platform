package console

import (
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/assistant"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// assistance 只提供授权检索、个人用量和待复核草稿。无跨产品操作、模型外发或直接开工单的入口。
func (a *api) assistance() {
	a.register("GET /api/v1/assistant", "assistant.read", "assistant.status", "domain", func(r request) (any, error) {
		return assistant.Status(r, r.tx, r.scope, r.query.Get("domain"))
	})
	a.register("POST /api/v1/assistant/ask", "assistant.read", "assistant.ask", "", func(r request) (any, error) {
		var q assistant.Question
		if strictjson.Decode(r.body, &q) != nil {
			return nil, access.ErrInvalid
		}
		return assistant.Ask(r, r.tx, r.scope, q)
	})
	a.register("POST /api/v1/assistant/drafts", "assistant.read", "assistant.draft", "", func(r request) (any, error) {
		var b assistant.Review
		if strictjson.Decode(r.body, &b) != nil {
			return nil, access.ErrInvalid
		}
		return assistant.SaveDraft(r, r.tx, r.scope, b)
	})
}
