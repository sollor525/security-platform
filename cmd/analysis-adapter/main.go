// analysis-adapter 默认离线转换一页脱敏资料。显式使用 sync 子命令才启用本机同步。
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/sollor525/security-platform/internal/analysisadapter"
)

// main 只打印不含输入内容的错误。失败时退出码为 1，离线输出须丢弃，持续同步须保留原断点。
func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run 分派 NSM、IPS、网关的离线转换和本机同步，默认沿用 NDR-NG 的离线参数和标准输入。
func run(args []string, in io.Reader, out, notice io.Writer) error {
	if len(args) > 0 && args[0] == "nsm" {
		return nsmCommand(args[1:], in, out, notice)
	}
	if len(args) > 0 && args[0] == "ips" {
		return ipsCommand(args[1:], in, out, notice)
	}
	if len(args) > 0 && args[0] == "segw" {
		return segwCommand(args[1:], in, out, notice)
	}
	if len(args) > 0 && args[0] == "sync" {
		return syncCommand(args[1:], in, out)
	}
	flags := flag.NewFlagSet("analysis-adapter", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "管理方已批准的来源映射文件")
	kind := flags.String("kind", "", "输入类型为 transactions 或 alerts")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *path == "" || (*kind != "transactions" && *kind != "alerts") {
		return errors.New("用法：analysis-adapter -config 映射文件 -kind transactions|alerts < 脱敏分页文件")
	}
	config, err := readConfig(*path)
	if err != nil {
		return err
	}
	page, err := io.ReadAll(io.LimitReader(in, analysisadapter.MaxPageBytes+1))
	if err != nil {
		return errors.New("读取标准输入失败，请重新提供完整的一页资料")
	}
	result, err := analysisadapter.Convert(config, page, *kind)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(out).Encode(result); err != nil {
		return errors.New("写出失败，请丢弃本次输出")
	}
	if _, err := fmt.Fprintf(notice, "已转换 %d 件，后续分页=%t，来源覆盖说明=%q。\n", len(result.Events), result.More, result.Coverage); err != nil {
		return errors.New("无法写入分页和覆盖说明，请丢弃本次输出")
	}
	return nil
}

// readConfig 只打开管理员指定的普通文件，限制读取上限，并在返回前关闭句柄。
func readConfig(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > analysisadapter.MaxConfigBytes {
		return nil, errors.New("请指定可读且不超过 64 KiB 的普通映射文件")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("无法打开映射文件")
	}
	data, err := io.ReadAll(io.LimitReader(f, analysisadapter.MaxConfigBytes+1))
	closed := f.Close()
	if err != nil || closed != nil {
		return nil, errors.New("读取或关闭映射文件失败")
	}
	return data, nil
}
