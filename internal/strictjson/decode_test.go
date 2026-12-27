package strictjson

import (
	"strings"
	"testing"
	"time"
)

// TestDecode 校验大小写、转义后重复字段、混入第二份正文、整数精度、缺少时点与嵌套上限。
func TestDecode(t *testing.T) {
	// item 仅用于核对数组内字段也按准确名称解码。
	type item struct {
		Value  uint64     `json:"value"` // 完整无符号读数。
		Time   *time.Time `json:"time"`  // 未提供观察时间时为空。
		Hidden string     `json:"-"`     // 不能由外部设置的字段。
	}
	var out map[string][]item
	if err := Decode([]byte(`{"events":[{"time":null,"value":18446744073709551615}]}`), &out); err != nil || out["events"][0].Value != ^uint64(0) {
		t.Fatalf("有效对象未正确解码，错误 %v", err)
	}
	for _, raw := range []string{
		"", "null", "{}", `{"a":1,"a":2}`, `{"k":[{"value":1,"\u0076alue":2}]}`,
		`{"k":[{"VALUE":1}]}`, `{"k":[{"Hidden":"x"}]}`, `{"k":[{"value":null}]}`, `{"k":[{"time":"bad"}]}`,
		`{"k":[{"time":"2026-12-20T08:00:00.0000000001Z"}]}`, `{"k":[{"time":"2026-12-20T08:00:00+24:00"}]}`,
		`{"k":[{"value":-1}]}`, `{"k":[{"value":1.1}]}`, `{"k":[{"value":18446744073709551616}]}`,
		`{"\ud800":[]}`, "\u00a0{}", "{}\v", "{\"\xff\":[]}",
		`{"k":[{}]}{}`, `{"a":` + strings.Repeat("[", 34) + strings.Repeat("]", 34) + "}",
	} {
		if raw == "{}" {
			if Decode([]byte(raw), nil) == nil {
				t.Fatal("不能向空目标解码")
			}
			continue
		}
		if Decode([]byte(raw), &out) == nil {
			t.Fatalf("错误接收 %q", raw)
		}
	}
}
