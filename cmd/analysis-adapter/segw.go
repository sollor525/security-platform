package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/sollor525/security-platform/internal/segwadapter"
)

// segwCommand 只转换一页获准的离线裁决与核对结果。输出和进度分开写，任一步失败须丢弃本页。
func segwCommand(args []string, in io.Reader, out, notice io.Writer) error {
	flags := flag.NewFlagSet("segw", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "已批准的网关导出范围和规则许可")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *path == "" {
		return errors.New("用法：analysis-adapter segw -config 授权配置文件 < 网关脱敏分页文件")
	}
	config, err := readConfig(*path)
	if err != nil {
		return err
	}
	// 多读一个字节识别超限，避免把完整前缀误当成整页。
	page, err := io.ReadAll(io.LimitReader(in, segwadapter.MaxPageBytes+1))
	if err != nil {
		return errors.New("读取标准输入失败，请重新提供完整的一页网关资料")
	}
	result, err := segwadapter.Convert(config, page)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(out).Encode(result); err != nil {
		return errors.New("写出网关告警失败，请丢弃本次输出")
	}
	if _, err := fmt.Fprintf(notice, "已转换 %d 条网关告警线索，后续分页=%t，采集失败、缺口或提前清退=%t，已核实时钟=%t。仅核对了本页保留记录。\n", len(result.Events), result.More, result.Gaps, result.TimeVerified); err != nil {
		return errors.New("无法写入网关分页和采集说明，请丢弃本次输出")
	}
	return nil
}
