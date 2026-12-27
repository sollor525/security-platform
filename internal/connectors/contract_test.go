package connectors

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestOpenAPI 核实合成样例、字段名、必填约束和入口认证。内部状态改名时契约也必须同步。
func TestOpenAPI(t *testing.T) {
	data, err := os.ReadFile("../../docs/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if err := json.Unmarshal(data, &spec); err != nil {
		t.Fatal(err)
	}
	paths := spec["paths"].(map[string]any)
	for path, method := range map[string]string{
		"/integration/v1/capabilities": "put", "/integration/v1/events": "post",
		"/integration/v1/receipts/{receipt}": "get", "/api/v1/assets": "get",
	} {
		op := paths[path].(map[string]any)[method].(map[string]any)
		identity := "ProductTLS"
		if strings.HasPrefix(path, "/api/") {
			identity = "ManagementSession"
		}
		if _, ok := op["security"].([]any)[0].(map[string]any)[identity]; !ok {
			t.Fatalf("错误的接口认证 %s", path)
		}
		if method == "get" {
			continue
		}
		raw := op["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["example"]
		name := "event"
		if method == "put" {
			name = "capabilities"
		}
		var original map[string]any
		if err := json.Unmarshal(sample(t, name), &original); err != nil || !reflect.DeepEqual(original, raw) {
			t.Fatalf("接口示例和合成文件不一致 %s", path)
		}
		if _, ok := op["responses"].(map[string]any)["503"].(map[string]any)["headers"].(map[string]any)["Retry-After"]; !ok {
			t.Fatalf("缺少重试说明 %s", path)
		}
	}
	schemas := spec["components"].(map[string]any)["schemas"].(map[string]any)
	for name, value := range map[string]any{"Declaration": declaration{}, "Agreement": agreement{}, "Event": event{},
		"Identity": identity{}, "Listener": listener{}, "Receipt": receipt{}, "Progress": progress{}, "Asset": Item{}, "Page": Page{}, "Error": fault{}} {
		schema := schemas[name].(map[string]any)
		fields := schema["properties"].(map[string]any)
		required := schema["required"].([]any)
		typ := reflect.TypeOf(value)
		if len(fields) != typ.NumField() || schema["additionalProperties"] != false {
			t.Fatalf("字段数量或限制不符 %s", name)
		}
		for i := range typ.NumField() {
			field, options, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			if fields[field] == nil || slices.Contains(required, any(field)) == strings.Contains(options, "omitempty") {
				t.Errorf("名称或必填规则有误 %s.%s", name, field)
			}
		}
	}
}
