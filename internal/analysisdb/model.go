// Package analysisdb 在 ClickHouse 保存有界的脱敏分析版本，发布和授权由管理库决定。
package analysisdb

import (
	"time"

	"github.com/sollor525/security-platform/internal/analytics"
)

// MaxSegments 限制一次发布、读取或清理的片数，约束参数长度和跨片扫描量。
const MaxSegments = 128

// Scope 由受信管理端从一次授权任务或已发布清单构造，不得从请求中直接取写入号。
type Scope struct {
	Enterprise string // 企业编号，不同企业和域的同名对象不共享统计。
	Domain     string // 观察域，限定一个已核实的可见范围。
	Batch      string // 管理库的版本号，32 位小写十六进制。单片接口也用它作片号。
}

// Piece 是本次要写入的一片新结果。关联告警和事件不能拆片，调用结束前不得修改。
type Piece struct {
	Batch    string             // 片号为持久分配的 32 位小写十六进制编号，不能改写旧片。
	Snapshot analytics.Snapshot // 本片包含的全部关联结果，可为空。
}

// Segment 是管理库保管的一项不可变引用，旧版和新版可以共用同一片。
type Segment struct {
	Batch string `json:"batch"` // 片号，限定在当前企业和域中。
	Seal  Seal   `json:"seal"`  // 当前片包含标记在内的完整性依据。
}

// Seal 由发布方保存在管理库，读取时须与该片全部行再次核实。
type Seal struct {
	Digest string `json:"digest"` // 含月份、逻辑键和内容的各行摘要排序后再取摘要，使用小写十六进制。
	Count  int    `json:"count"`  // 合并物理重复行后的明细和事件数，不含片标记。
}

// Filter 限定同一版本内的统计范围和两个独立明细页。时间与筛选条件不改变入库的关联结论。
type Filter struct {
	From        time.Time `json:"from"`         // 起点，含。起止都为零时查看整版。
	To          time.Time `json:"to"`           // 终点，不含。
	Clock       string    `json:"clock"`        // observed 按发生时刻，received 按首次接收时刻。
	Bucket      string    `json:"bucket"`       // auto 自动选择；minute、hour、day 按世界时自然段，起止须覆盖至多 120 段。
	Source      string    `json:"source"`       // 原始产品实例。
	Sensor      string    `json:"sensor"`       // 观察点。
	Business    string    `json:"business"`     // 业务引用。
	Direction   string    `json:"direction"`    // 方向。
	CallID      string    `json:"call_id"`      // 调用编号，事务和告警同时查。
	Service     string    `json:"service"`      // 限定事务所属服务。
	NativeID    string    `json:"native_id"`    // 限定来源事务号。
	Template    string    `json:"template"`     // 限定已脱敏接口模板。
	Protocol    string    `json:"protocol"`     // 限定事务的协议。
	Method      string    `json:"method"`       // HTTP 请求方法，区分大小写。
	Match       string    `json:"match"`        // 按同次调用的关联结果筛选事务。
	Status      string    `json:"status"`       // 最终状态码，unknown 表示未知。
	State       string    `json:"state"`        // 事务两侧的完整程度。
	AlertID     string    `json:"alert_id"`     // 仅供管理端按 64 位小写十六进制逻辑号核对单条告警，不返回事务。
	Rule        string    `json:"rule"`         // 限定告警规则。
	RuleVersion string    `json:"rule_version"` // 原规则修订。
	RawLevel    string    `json:"raw_level"`    // 原始告警等级。
	Level       string    `json:"level"`        // 限定告警统一等级。
	Confidence  string    `json:"confidence"`   // 来源判断是否已核实。
	Suppressed  string    `json:"suppressed"`   // true 已抑制，false 未抑制，留空查全部。
	Gap         string    `json:"gap"`          // 线索原因，none 表示没有缺口。
	Object      string    `json:"object"`       // 限定告警归属对象。
	IncidentID  string    `json:"incident_id"`  // 限定关联事件。
	TxPage      int       `json:"tx_page"`      // 事务页，从 1 开始。
	AlertPage   int       `json:"alert_page"`   // 告警页，从 1 开始。
	Limit       int       `json:"limit"`        // 每类每页 1～100 行，缺省 20。
	ExportAll   string    `json:"-"`            // 仅由已核实导出许可的调用方设置为 transactions 或 alerts。空值沿用普通分页。
	Sort        string    `json:"sort"`         // recent 按时间降序，duration 按有效时长降序。
}

// TransactionStats 对筛选命中的来源事务、不同调用和已确认的多点调用分别计数。请求指标只取主观察点。
type TransactionStats struct {
	Observations    int      `json:"observations"`     // 有效来源观察数，同件重投除外。
	Transactions    int      `json:"transactions"`     // 来源事务行数，供事务分页。
	Retries         int      `json:"retries"`          // 原件重投次数，不是业务重试。
	Calls           int      `json:"calls"`            // 主观察点有效请求或已确认跨点关系中的不同调用数。
	ConfirmedCalls  int      `json:"confirmed_calls"`  // 其中已有多点证据的不同调用，筛选后只见一端仍计入。
	Unmatched       int      `json:"unmatched"`        // 缺少可信调用号或无法归入主观察点的来源事务数。
	Candidates      int      `json:"candidates"`       // 关联待核实的来源事务数，可与未归属重叠。
	Requests        int      `json:"requests"`         // 主观察点有可信请求时间的请求数。
	Missing         int      `json:"missing"`          // 主观察点缺一侧的事务数。
	Conflicts       int      `json:"conflicts"`        // 存在证据冲突的来源事务数。
	Responses       int      `json:"responses"`        // 主观察点可判最终状态的响应数。
	Errors          int      `json:"errors"`           // 主观察点最终状态 5xx 的数量。
	ErrorRatio      *float64 `json:"error_ratio"`      // 错误数除以可判状态数，零分母为空。
	Rate            *float64 `json:"rate"`             // 显式发生时间窗口每秒观测请求数，其余口径为空。
	Durations       int      `json:"durations"`        // 主观察点的有效时长样本数。
	P50MS           *float64 `json:"p50_ms"`           // 毫秒，升序后向上取整的位置，无样本为空。
	P95MS           *float64 `json:"p95_ms"`           // 毫秒，第 95 百分位，无样本为空。
	RequestBytes    *int64   `json:"request_bytes"`    // 主观察点请求字节总和，无样本为空。
	ResponseBytes   *int64   `json:"response_bytes"`   // 主观察点响应字节总和，无样本为空。
	RequestSamples  int      `json:"request_samples"`  // 有请求字节记录的样本数。
	ResponseSamples int      `json:"response_samples"` // 有响应字节记录的样本数。
}

// AlertStats 保留告警不同口径，线索与独立告警可重合，不能相加。
type AlertStats struct {
	Deliveries int `json:"deliveries"` // 接收口径逐件按首次受理归段，发生口径按所属告警的发生时刻归段。
	Retries    int `json:"retries"`    // 窗口内原件的额外重投次数，不推断重投的实际时刻。
	Copies     int `json:"copies"`     // 窗口内已核实的额外副本，即使首件在窗口外也计入。
	Alerts     int `json:"alerts"`     // 告警明细行数，接收口径按首份交付归段。
	Findings   int `json:"findings"`   // 原生身份可以核实的事实数。
	Clues      int `json:"clues"`      // 存在缺口的告警行数。
	Suppressed int `json:"suppressed"` // 只抑制展示或通知的告警行数，不扣减事实。
	Calls      int `json:"calls"`      // 已关联的不同调用数。
	Incidents  int `json:"incidents"`  // 已成案的不同事件数。
}

// Bucket 只列有主观察点请求或告警交付的时间段，不能从空白区间推断采集正常。
// 调用和事件逐段去重，同一编号跨段出现时，各段之和可能大于整个窗口内的去重总数。
type Bucket struct {
	Start      time.Time `json:"start"`      // 世界时自然段起点，首段可能早于筛选起点，计数仍限于筛选范围。
	Requests   int       `json:"requests"`   // 主观察点请求数。
	Errors     int       `json:"errors"`     // 主观察点 5xx 数。
	Findings   int       `json:"findings"`   // 可核实原生身份的独立告警数。
	Deliveries int       `json:"deliveries"` // 告警交付数，按接收时间时逐份归段。
	Retries    int       `json:"retries"`    // 本段告警原件的额外重投数。
	Copies     int       `json:"copies"`     // 本段已证实的额外副本数，首份可能在其他段。
	Alerts     int       `json:"alerts"`     // 告警明细行数，按接收时间时只认首份。
	Clues      int       `json:"clues"`      // 含缺口的告警行数，与独立告警可重叠。
	Suppressed int       `json:"suppressed"` // 已抑制的告警行数，不扣减事实数。
	Calls      int       `json:"calls"`      // 由本段告警引用的不同调用数。
	Incidents  int       `json:"incidents"`  // 本段告警已归入的不同事件数。
}

// Group 按数量降序、同量按名称升序展示，分组各自独立统计。
type Group struct {
	Name  string `json:"name"`  // 对应的来源、规则、对象、服务、等级或状态。
	Count int    `json:"count"` // 该组记录数。
}

// Result 只包含当前条件下的一次查询结果，明细翻页不改变统计和排行。
type Result struct {
	TransactionStats TransactionStats           `json:"transaction_stats"` // 事务全量统计。
	AlertStats       AlertStats                 `json:"alert_stats"`       // 告警全量统计。
	Transactions     []analytics.TransactionRow `json:"transactions"`      // 事务明细当前页。
	Alerts           []analytics.AlertRow       `json:"alerts"`            // 告警明细当前页。
	BucketSeconds    int64                      `json:"bucket_seconds"`    // 每个时段的秒数。
	Trend            []Bucket                   `json:"trend"`             // 按选定时刻划分的趋势。
	Services         []Group                    `json:"services"`          // 主观察点请求的服务排行。
	Statuses         []Group                    `json:"statuses"`          // 主观察点请求的最终状态分布。
	Sources          []Group                    `json:"sources"`           // 独立告警的来源排行。
	Rules            []Group                    `json:"rules"`             // 独立告警的规则排行。
	Objects          []Group                    `json:"objects"`           // 独立告警的归属对象排行。
	Levels           []Group                    `json:"levels"`            // 独立告警的统一等级分布。
}
