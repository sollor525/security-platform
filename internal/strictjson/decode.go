// Package strictjson 校验外部 JSON 对象，避免同一份输入在不同组件间被解释为不同含义。
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// 外部时间最细到纳秒。标准解码可能静默截断更高精度，也可能接受无效的时区偏移。
var timestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

// Decode 解码调用方已限制长度的单个对象。目标须为非空指针，任何错误都应丢弃目标，不向用户回显原始输入。
func Decode(data []byte, target any) error {
	v := reflect.ValueOf(target)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return errors.New("JSON 解码目标须为非空指针")
	}
	data = bytes.Trim(data, " \r\n\t")
	if len(data) == 0 || data[0] != '{' || !utf8.Valid(data) || !json.Valid(data) {
		return errors.New("需要一个完整的 UTF-8 JSON 对象")
	}
	// 标准解码默认接受重复键和大小写变体。先按字段标签校验所有层次，再交给类型解码器检查数值和时间。
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := check(dec, v.Elem().Type(), 0); err != nil {
		return err
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return fmt.Errorf("JSON 类型或字段值错误：%w", err)
	}
	return nil
}

// check 消费一个已通过语法校验的值。动态映射仍检查重复键，嵌套深度限制在 32 层以内。
func check(dec *json.Decoder, t reflect.Type, depth int) error {
	if depth > 32 {
		return errors.New("JSON 嵌套超过 32 层")
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if token == nil && t.Kind() != reflect.Pointer && t.Kind() != reflect.Interface {
		return errors.New("非可选字段不能为 null")
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == reflect.TypeFor[time.Time]() && token != nil {
		if value, ok := token.(string); !ok || !timestamp.MatchString(value) {
			return errors.New("时间须带有效时区，秒的小数部分最多九位")
		}
	}
	switch token {
	case json.Delim('{'):
		seen := make(map[string]bool)
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name := key.(string)
			if strings.ContainsRune(name, utf8.RuneError) {
				return errors.New("JSON 字段名含无法确认的字符")
			}
			if seen[name] {
				return errors.New("JSON 字段重复")
			}
			seen[name] = true
			next := reflect.TypeFor[any]()
			switch t.Kind() {
			case reflect.Map:
				next = t.Elem()
			case reflect.Struct:
				next = fieldType(t, name)
				if next == nil {
					return errors.New("JSON 字段未声明或大小写不符")
				}
			}
			if err := check(dec, next, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		next := reflect.TypeFor[any]()
		if t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
			next = t.Elem()
		}
		for dec.More() {
			if err := check(dec, next, depth+1); err != nil {
				return err
			}
		}
	default:
		if s, ok := token.(string); ok && strings.ContainsRune(s, utf8.RuneError) {
			return errors.New("JSON 字符串含无法确认的字符")
		}
		return nil
	}
	_, err = dec.Token()
	return err
}

// fieldType 按导出字段的原名或 JSON 标签精确匹配，未标注名称的嵌入结构沿用外层对象。
func fieldType(t reflect.Type, name string) reflect.Type {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if tag == "-" {
			continue
		}
		if f.Anonymous && tag == "" && f.Type.Kind() == reflect.Struct {
			if sub := fieldType(f.Type, name); sub != nil {
				return sub
			}
			continue
		}
		if f.IsExported() && (name == tag && tag != "" || tag == "" && name == f.Name) {
			return f.Type
		}
	}
	return nil
}
