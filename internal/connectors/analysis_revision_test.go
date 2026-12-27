package connectors

import (
	"errors"
	"testing"

	"github.com/sollor525/security-platform/internal/access"
)

// TestAnalysisRevision 限制旧轮次、重名请求头和非规范数字，保留不携带修订的直接产品交付。
func TestAnalysisRevision(t *testing.T) {
	for _, values := range [][]string{nil, {"2"}} {
		if err := checkRevision(values, 2); err != nil {
			t.Fatal(err)
		}
	}
	for _, values := range [][]string{{"2", "2"}, {"2, 2"}, {"-1"}, {"0"}, {""}, {"+2"}, {"02"}, {"9223372036854775808"}} {
		if !errors.Is(checkRevision(values, 2), access.ErrInvalid) {
			t.Fatalf("应拒绝修订 %v", values)
		}
	}
	for _, v := range []string{"1", "3"} {
		err := checkRevision([]string{v}, 2)
		code, why := failure(err, "analysis.accept")
		if !errors.Is(err, access.ErrConflict) || code != 409 || why != "revision_conflict" {
			t.Fatal("未区分交付与修订冲突")
		}
	}
}
