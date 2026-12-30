// Package analysissync 负责本机产品只读分页、逐件确认及断点保存，产品适配器只返回授权后的摘要。
package analysissync

import (
	"context"
	"encoding/json"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
)

// Config 限定一个产品、一个观察点和一个生产周期，来源参数由对应适配器严格核对。
type Config struct {
	Declaration     analysis.Declaration `json:"declaration"`      // 平台批准的 2.0 只读声明，含产品版本和分析设置修订。
	SourceEpoch     string               `json:"source_epoch"`     // 已核对的来源生产周期，来源换库后不可复用。
	Source          json.RawMessage      `json:"source"`           // 产品专用只读参数或离线页许可，账号和密钥须使用独立文件。
	Destination     Destination          `json:"destination"`      // 双向证书平台入口。
	StateDir        string               `json:"state_dir"`        // 本机独占断点目录，只属于此份配置。
	IntervalSeconds int                  `json:"interval_seconds"` // 两次读取轮次之间的等待秒数，1～86400。
	MaxPages        int                  `json:"max_pages"`        // 单轮最多读取 1～1000 页，未到末页时保留断点。
	ValidUntil      time.Time            `json:"valid_until"`      // 许可截止世界时，达到后停止读取和提交。
}

// Destination 只允许通过独立证书访问指定的本机平台，配置不含私钥原文。
type Destination struct {
	Address  string `json:"address"`   // 数字回环地址和非零端口。
	CAFile   string `json:"ca_file"`   // 仅信任此文件内的服务签发证书。
	CertFile string `json:"cert_file"` // 与产品实例绑定的本机证书链。
	KeyFile  string `json:"key_file"`  // 当前用户独占的客户端私钥文件。
}

// ReadEndpoint 只读管理查询端点。账号资料单独注入，不能出现在命令行参数或断点内。
type ReadEndpoint struct {
	Address   string `json:"address"`    // 数字回环地址和非零端口。
	CAFile    string `json:"ca_file"`    // 独立的管理接口签发证书文件。
	BasicFile string `json:"basic_file"` // 仅当前用户读取的 HTTP Basic 账号文件。
}

// Source 每次只查询一页。首次游标为空，后续传入上一页已逐件确认的非敏感位置。
// 来源不得在返回错误时附带可推进的位置，错误内容应为不含响应、票据或账号的固定说明。
type Source interface {
	// Identity 返回管理来源签发机构与用户名的联合摘要，或获批离线页摘要，不含密码。
	Identity() string
	// ReadPage 读取指定位置的一页，不推进持久断点。
	ReadPage(ctx context.Context, cursor json.RawMessage) (Page, error)
}

// Page 即使没有可交付记录也可推进来源位置。快照票据、原始端点和原文不能放入 Next。
type Page struct {
	Events []analysis.Event // 最多 200 份获准摘要。
	Next   json.RawMessage  // 下一次读取的持久游标，须为不含敏感内容的 JSON 对象。
	Done   bool             // 已到本轮末页，等待下一次轮询。
	Gaps   []string         // 覆盖缺口的固定英文短码，不能填入原始资料。
}

// Status 仅输出本轮处理进度，不含原件、查询凭据、回执和产品内编号。
type Status struct {
	Pages   int      `json:"pages"`   // 本轮完整确认的页数。
	Stored  int      `json:"stored"`  // 已取得平台持久接收回执的件数，不能推断已发布。
	Known   int      `json:"known"`   // 本地已确认并按摘要核对一致的件数。
	Pending int      `json:"pending"` // 本机仍待确认的件数。
	Done    bool     `json:"done"`    // 已到本轮末页。
	Gaps    []string `json:"gaps"`    // 上次确认末页以来的来源限制，另加本轮分页或暂停标记。
}
