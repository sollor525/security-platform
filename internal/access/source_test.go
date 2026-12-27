package access

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// verifySourceRefresh 用两个专用测试事务重现后台任务等待授权切换的情形。
// 确认读取者已经等待当前事务的行锁再提交，避免靠固定延时猜测语句是否已建立快照。
func (f fixture) verifySourceRefresh(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	enterprise := f.config.EnterpriseID
	id := f.config.Sources[0].ID
	err := pgx.BeginFunc(ctx, f.pool, func(reader pgx.Tx) error {
		pid := int32(reader.Conn().PgConn().PID())
		done := make(chan struct{})
		var current Source
		var readErr error
		started := false
		writeErr := pgx.BeginFunc(ctx, f.pool, func(writer pgx.Tx) error {
			// 仅改变本用例生成的合成来源，未提交前另一连接仍能看到旧域。
			if _, err := writer.Exec(ctx, `UPDATE security_platform.principals SET source_revision=source_revision+1
                WHERE enterprise_id=$1 AND principal_id=$2`, enterprise, id); err != nil {
				return err
			}
			if _, err := writer.Exec(ctx, `UPDATE security_platform.principal_domains SET domain_id='west-prod'
                WHERE enterprise_id=$1 AND principal_id=$2`, enterprise, id); err != nil {
				return err
			}
			started = true
			go func() {
				defer close(done)
				current, readErr = ResolveSource(ctx, reader, enterprise, id)
			}()
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-done:
					return errors.New("后台核准未等待正在切换的来源")
				case <-ticker.C:
					var waiting bool
					if err := writer.QueryRow(ctx, "SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))", pid).Scan(&waiting); err != nil {
						return err
					}
					if waiting {
						return nil
					}
				}
			}
		})
		// 等待并发读取结束后才可让外层事务复用或释放相同连接。
		if started {
			<-done
		}
		if writeErr != nil || readErr != nil {
			return errors.Join(writeErr, readErr)
		}
		if current.Revision != 2 || !slices.Equal(current.Domains, []string{"west-prod"}) {
			return errors.New("来源修订和观察域没有一起更新")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
