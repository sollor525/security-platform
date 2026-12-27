package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/sollor525/security-platform/internal/ipsadapter"
)

// ipsCommand 只离线核对一页 IPS 告警。标准输出只含转换结果，写出或提示失败须丢弃本次全部输出。
func ipsCommand(args []string, in io.Reader, out, notice io.Writer) error {
	flags := flag.NewFlagSet("ips", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "已批准的 IPS 导出范围和签名许可")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *path == "" {
		return errors.New("用法：analysis-adapter ips -config 授权配置文件 < IPS 脱敏文件")
	}
	config, err := readConfig(*path)
	if err != nil {
		return err
	}
	// 多读一个字节，防止超限文件因截断为完整对象而通过校验。
	page, err := io.ReadAll(io.LimitReader(in, ipsadapter.MaxPageBytes+1))
	if err != nil {
		return errors.New("读取标准输入失败，请重新提供完整的一页 IPS 资料")
	}
	result, err := ipsadapter.Convert(config, page)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(out).Encode(result); err != nil {
		return errors.New("写出 IPS 告警失败，请丢弃本次输出")
	}
	if _, err := fmt.Fprintf(notice, "已转换 %d 条 IPS 签名告警线索。仅核对本页的单次命中，采集和导出覆盖范围未知。\n", len(result.Events)); err != nil {
		return errors.New("无法写入 IPS 覆盖说明，请丢弃本次输出")
	}
	return nil
}
