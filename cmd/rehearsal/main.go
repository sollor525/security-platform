// Command rehearsal 通过标准输入和输出核对离线审批样例。不会启动服务或连接产品。
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/sollor525/security-platform/internal/rehearsal"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// main 缺省只读。只有显式打开模拟选项时才推进纯内存替身。
func main() {
	simulate := flag.Bool("simulate", false, "核对固定的合成替身结果，默认只读")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(os.Stdin, os.Stdout, *simulate); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run 最多读取 1 MiB 的单个输入对象。不把不合规的原文写进错误输出。
func run(in io.Reader, out io.Writer, simulate bool) error {
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil {
		return fmt.Errorf("读取演练输入失败：%w", err)
	}
	if len(raw) > limit {
		return errors.New("演练资料超过 1 MiB")
	}
	var s rehearsal.Scenario
	if err := strictjson.Decode(raw, &s); err != nil {
		return errors.New("需要单个符合演练约定的 UTF-8 JSON 对象")
	}
	result, err := rehearsal.Run(s, simulate)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "    ")
	if err := encoder.Encode(result); err != nil {
		return fmt.Errorf("输出演练结果失败：%w", err)
	}
	return nil
}
