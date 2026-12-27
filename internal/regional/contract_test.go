package regional

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/strictjson"
)

// contractObject 沿 OpenAPI 的对象路径取值，缺少节点或类型不符时给出具体位置。
func contractObject(t *testing.T, object map[string]any, path ...string) map[string]any {
	t.Helper()
	for _, key := range path {
		next, ok := object[key].(map[string]any)
		if !ok {
			t.Fatalf("区域契约 %s 缺少对象 %s", strings.Join(path, "/"), key)
		}
		object = next
	}
	return object
}

// checkFields 对照实际传输结构检查字段、必填项和未知字段限制。输出时固定带出的两个零值允许输入时省略。
func checkFields(t *testing.T, schemas map[string]any, name string, value any) {
	t.Helper()
	schema := contractObject(t, schemas, name)
	fields := contractObject(t, schema, "properties")
	required, ok := schema["required"].([]any)
	typ := reflect.TypeOf(value)
	if !ok || schema["type"] != "object" || schema["additionalProperties"] != false || len(fields) != typ.NumField() {
		t.Fatalf("%s 类型、字段数或未知字段限制与实现不符", name)
	}
	count := 0
	for i := range typ.NumField() {
		field, options, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		optional := options == "omitempty" || name == "RegionalReading" && field == "elapsed_ms" ||
			name == "RegionalCounter" && field == "width_bits"
		if fields[field] == nil || slices.Contains(required, any(field)) == optional {
			t.Errorf("%s.%s 缺少定义或必填规则错误", name, field)
		}
		if !optional {
			count++
		}
	}
	if len(required) != count {
		t.Errorf("%s 必填字段存在遗漏、重复或多余项", name)
	}
}

// TestRegionalOpenAPI 核实采集器专用身份、读数和回执格式、错误码及样例。只读本地文件，不需要证书或数据库。
func TestRegionalOpenAPI(t *testing.T) {
	data, err := os.ReadFile("../../docs/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	// 使用十进制原文检查 64 位整数上限，避免浮点舍入掩盖错误。
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var doc map[string]any
	if err := decoder.Decode(&doc); err != nil || !json.Valid(data) || doc["openapi"] != "3.1.0" {
		t.Fatalf("区域接入契约不是完整的 OpenAPI 3.1 文档，%v", err)
	}
	path := contractObject(t, doc, "paths", "/integration/v1/regional")
	op := contractObject(t, path, "post")
	auth := contractObject(t, doc, "components", "securitySchemes", "CollectorTLS")
	if len(path) != 1 || auth["type"] != "mutualTLS" || !reflect.DeepEqual(op["security"], []any{map[string]any{"CollectorTLS": []any{}}}) {
		t.Fatal("区域入口必须只接受提交方法与独立采集器证书")
	}
	schemas := contractObject(t, doc, "components", "schemas")
	for name, value := range map[string]any{
		"RegionalBatch": Batch{}, "RegionalReading": Reading{}, "RegionalCounter": Counter{}, "RegionalNeighbor": Neighbor{},
		"RegionalNotice": Notice{}, "RegionalFlow": Flow{}, "RegionalResource": Resource{}, "RegionalReceipt": Receipt{},
	} {
		checkFields(t, schemas, name, value)
	}
	if contractObject(t, schemas, "RegionalID")["pattern"] != idPattern.String() {
		t.Error("区域标识须以 ASCII 字母或数字开头")
	}
	readings := contractObject(t, schemas, "RegionalBatch", "properties", "readings")
	if readings["minItems"] != json.Number("1") || readings["maxItems"] != json.Number("256") ||
		contractObject(t, readings, "items")["$ref"] != "#/components/schemas/RegionalReading" {
		t.Error("批内条数或读数引用错误")
	}
	for _, name := range []string{"RegionalCounter", "RegionalFlow"} {
		b := contractObject(t, schemas, name, "properties", "bytes")
		if b["type"] != "integer" || b["minimum"] != json.Number("0") || b["maximum"] != json.Number("18446744073709551615") {
			t.Errorf("%s.bytes 没有完整表达无符号 64 位字节数", name)
		}
	}
	req := contractObject(t, op, "requestBody")
	input := contractObject(t, req, "content", "application/json")
	responses := contractObject(t, op, "responses")
	output := contractObject(t, responses, "200", "content", "application/json")
	if req["required"] != true || contractObject(t, input, "schema")["$ref"] != "#/components/schemas/RegionalBatch" ||
		contractObject(t, output, "schema")["$ref"] != "#/components/schemas/RegionalReceipt" {
		t.Fatal("区域请求或回执绑定了错误的契约")
	}
	// 文档只展示样例的第一条。按实际解码、计划校验和重新编码顺序核对摘要，不对缩进后的示例求摘要。
	plan, original := example(t)
	original.Readings = original.Readings[:1]
	var batch Batch
	readContractExample(t, input, &batch)
	if !reflect.DeepEqual(batch, original) {
		t.Fatal("区域提交样例与合成批次的第一条不一致")
	}
	if err := Check(plan, batch, time.Date(2026, 1, 12, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("样例不符合合成计划，%v", err)
	}
	raw, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	receipt := Receipt{Accepted: -1, Duplicates: -1, Historical: -1, Events: -1}
	readContractExample(t, output, &receipt)
	want := Receipt{EnterpriseID: plan.EnterpriseID, CollectorID: plan.CollectorID, Domain: batch.Domain, Cycle: batch.Cycle,
		Lease: batch.Lease, Sequence: batch.Sequence, BatchSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Accepted: 1}
	if receipt != want {
		t.Fatal("回执示例的归属、规范化摘要或首条计数基准不符")
	}
	// 区域入口的错误体只有 code，没有产品事件的请求号、重试标志或 Retry-After 头。
	codes := map[string]string{"400": "invalid", "401": "unauthenticated", "403": "forbidden", "409": "conflict",
		"413": "too_large", "415": "unsupported_media", "503": "unavailable"}
	fault := contractObject(t, schemas, "RegionalError")
	declared, ok := contractObject(t, fault, "properties", "code")["enum"].([]any)
	if !ok || len(responses) != len(codes)+1 || len(declared) != len(codes) || len(contractObject(t, fault, "properties")) != 1 ||
		fault["additionalProperties"] != false || !reflect.DeepEqual(fault["required"], []any{"code"}) {
		t.Fatal("区域错误响应的代码或字段边界不符")
	}
	for status, code := range codes {
		response := contractObject(t, responses, status)
		body := contractObject(t, response, "content", "application/json")
		schema := contractObject(t, body, "schema")
		if response["headers"] != nil || !slices.Contains(declared, any(code)) || schema["$ref"] != "#/components/schemas/RegionalError" ||
			contractObject(t, schema, "properties", "code")["const"] != code || !reflect.DeepEqual(body["example"], map[string]any{"code": code}) {
			t.Errorf("HTTP %s 区域错误码与实现不符", status)
		}
	}
}

// readContractExample 让文档中的请求和回执经过实际严格解码，未知、改名或类型有误的字段均使测试失败。
func readContractExample(t *testing.T, part map[string]any, target any) {
	t.Helper()
	body, err := json.Marshal(contractObject(t, part, "example"))
	if err != nil {
		t.Fatal(err)
	}
	if err := strictjson.Decode(body, target); err != nil {
		t.Fatal(err)
	}
}

// TestRegionalInputDefaults 对照严格解码和计划校验核实可省略的零值、必填读数与按协议区分的字段。
func TestRegionalInputDefaults(t *testing.T) {
	plan, batch := example(t)
	for _, tc := range []struct {
		item    string // 合成计划的采集项。
		payload string // 已结束的单项测量，均省略 elapsed_ms。
		ok      bool   // 经严格解码并核对计划后应当获准。
	}{
		{"port-a7-rx", `"counter":{"boot":"b","bytes":0,"continuity":"unknown"}`, true},
		{"port-a7-rx", `"counter":{"boot":"b","continuity":"unknown"}`, false},
		{"port-a7-rx", `"counter":{"boot":"b","width_bits":32,"bytes":4294967296,"continuity":"continuous"}`, false},
		{"cpu", `"value":0,"observed_at":null,"counter":null`, true},
		{"cpu", `"value":null`, false},
		{"netflow", `"flow":{"exporter":"east-read","observation_domain":"a","bytes":0}`, true},
		{"netflow", `"flow":{"exporter":"east-read","observation_domain":"a","bytes":null}`, false},
		{"syslog", `"notification":{"kind":"fault","facility":0,"severity":0}`, true},
		{"syslog", `"notification":{"kind":"fault"}`, false},
		{"link-notice", `"notification":{"kind":"fault","facility":0,"severity":0}`, false},
		{"neighbor", `"neighbor":{"chassis_type":"local","chassis_id":"a","port_type":"local","port_id":"b"}`, false},
	} {
		raw := fmt.Sprintf(`{"id":"obs","item_id":%q,"device_epoch":"unit-1","status":"ok","attempt":1,%s}`, tc.item, tc.payload)
		var reading Reading
		if err := strictjson.Decode([]byte(raw), &reading); err != nil {
			t.Fatalf("%s 读数未通过结构校验，%v", tc.item, err)
		}
		batch.Readings = []Reading{reading}
		err := Check(plan, batch, time.Time{})
		if (err == nil) != tc.ok || reading.ElapsedMS != 0 || reading.Counter != nil && tc.ok && reading.Counter.Width != 0 {
			t.Fatalf("%s 的默认值或必填规则不符，%v", tc.item, err)
		}
	}
}
