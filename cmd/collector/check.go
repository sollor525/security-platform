package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/sollor525/security-platform/internal/regional"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// decodeOffline 限制单份计划或样例为 1 MiB，使用严格 JSON 解码，不向输出复制业务正文。
func decodeOffline(r io.Reader, target any) error {
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return fmt.Errorf("读取离线摘要失败，%w", err)
	}
	if len(data) > limit {
		return errors.New("离线摘要超过 1 MiB")
	}
	if err := strictjson.Decode(data, target); err != nil {
		return errors.New("离线 JSON 的字段或类型不符合要求")
	}
	return nil
}

// readPlan 严格解码本地常规文件，检查与缓存使用同一份计划格式。读取失败时调用方须丢弃计划。
func readPlan(path string, plan *regional.Config) (err error) {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("读取计划文件属性失败，%w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("请提供本地常规计划文件")
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("打开计划失败，%w", err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	return decodeOffline(f, plan)
}

// checkSummary 仅读取指定的本地常规计划文件及标准输入。通过只表示样例与计划相符，不能代替平台授权。
func checkSummary(path string, in io.Reader, out io.Writer) error {
	var plan regional.Config
	var batch regional.Batch
	if err := readPlan(path, &plan); err != nil {
		return err
	}
	if err := decodeOffline(in, &batch); err != nil {
		return err
	}
	if err := regional.Check(plan, batch, time.Now()); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"checked": len(batch.Readings), "offline": true})
}
