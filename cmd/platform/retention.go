package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/retention"
)

// archiveKey 只接受标准输入的一行 64 位十六进制文本。原始字节用完立即清空，不能在错误中带回输入。
func archiveKey(input io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(input, 67))
	defer clear(raw)
	if err != nil {
		return nil, fmt.Errorf("读取归档材料失败：%w", err)
	}
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	raw = bytes.TrimSuffix(raw, []byte("\r"))
	invalid := errors.New("请通过标准输入提供 64 个十六进制字符的归档密钥")
	if len(raw) != 64 {
		return nil, invalid
	}
	key := make([]byte, 32)
	if _, err := hex.Decode(key, raw); err != nil {
		clear(key)
		return nil, invalid
	}
	return key, nil
}

// preserve 按已登记的企业和类别执行一项保留操作。入口只输出清单和状态，不在本地写出原件或归档密钥。
func preserve(ctx context.Context, pool *pgxpool.Pool, input, secret io.Reader, out io.Writer) error {
	var r retention.Request
	if err := readObject(input, 1<<20, &r); err != nil {
		return fmt.Errorf("读取保留指令：%w", err)
	}
	var key []byte
	switch r.Action {
	case "archive", "verify", "release", "restore":
		var err error
		key, err = archiveKey(secret)
		if err != nil {
			return err
		}
		defer clear(key)
	}
	result, err := retention.Run(ctx, pool, r, key)
	if err != nil {
		return operationError("处理资料保留", err)
	}
	if err := json.NewEncoder(out).Encode(result); err != nil {
		return fmt.Errorf("操作已提交但写出清单失败，请重新查询：%w", err)
	}
	return nil
}
