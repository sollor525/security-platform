package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/sollor525/security-platform/internal/nsmadapter"
)

// nsmCommand 只离线转换一次单独批准的查看者页，输入超限、写出或提示失败须丢弃整页。
func nsmCommand(args []string, in io.Reader, out, notice io.Writer) error {
	flags := flag.NewFlagSet("nsm", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "已批准的 NSM 导出页及核实依据")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *path == "" {
		return errors.New("用法：analysis-adapter nsm -config 授权文件 < NSM 查看者事件页")
	}
	config, err := readConfig(*path)
	if err != nil {
		return err
	}
	// 保留原始换行及全部空白进行摘要核对，多读一字节识别超限。
	page, err := io.ReadAll(io.LimitReader(in, nsmadapter.MaxPageBytes+1))
	if err != nil {
		return errors.New("读取 NSM 查看者事件页失败")
	}
	result, err := nsmadapter.Convert(config, page)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(out).Encode(result); err != nil {
		return errors.New("写出 NSM 告警失败，请丢弃本次输出")
	}
	if _, err := fmt.Fprintf(notice, "已转换 %d 条 NSM 请求检测。只核对本页，采集与导出覆盖范围未知。\n", len(result.Events)); err != nil {
		return errors.New("无法写入 NSM 核对说明，请丢弃本次输出")
	}
	return nil
}
