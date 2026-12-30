// Package access 管理本地人员、机器来源和访问范围。身份取自受信配置，不从业务正文推断。
package access

import (
	"errors"
	"slices"
	"time"
)

var (
	ErrUnauthenticated = errors.New("身份无效或已失效")
	ErrForbidden       = errors.New("未获授权")
	ErrConflict        = errors.New("编号、版本或当前状态冲突")
	ErrInvalid         = errors.New("输入字段或取值无效")
)

// Config 是单个企业的完整访问策略。调用方保留所有权，并在提交期间保持内容不变。
type Config struct {
	EnterpriseID     string            `json:"enterprise_id"`     // 企业的非零 UUID，首次创建后不可更改。
	Name             string            `json:"name"`              // 企业显示名，不参与身份判断。
	ExpectedRevision int64             `json:"expected_revision"` // 上一次成功修订号，首次为零。
	IdleMinutes      int               `json:"idle_minutes"`      // 空闲超时分钟数，正整数。
	MaxMinutes       int               `json:"max_minutes"`       // 会话最长分钟数，不小于空闲超时。
	Sites            []Site            `json:"sites"`             // 所有站点及观察域，已登记的域不能移到另一站点。
	Users            []User            `json:"users"`             // 人员清单，包括停用和退役主体。
	Sources          []Source          `json:"sources"`           // 机器清单，不得与人员复用标识。
	Passwords        map[string]string `json:"-"`                 // 外部单独提供的本地口令，按主体号索引，不进入配置文件。
}

// Site 描述企业内的一个站点及其负责部门，授权以观察域为单位。
type Site struct {
	ID         string   `json:"id"`         // 企业内稳定站点号。
	Name       string   `json:"name"`       // 站点显示名。
	Department string   `json:"department"` // 所属部门。
	Owner      string   `json:"owner"`      // 责任人或责任组。
	Domains    []string `json:"domains"`    // 企业内唯一、与本站点绑定的观察域编号。
}

// User 是企业内的人员账号。外部账号只凭预先核准的稳定主体号查找，同名账号不会自动合并。
type User struct {
	ID              string     `json:"id"`                         // 登录用的稳定主体号。
	Name            string     `json:"name"`                       // 人员显示名，不可用来登录。
	Role            string     `json:"role"`                       // 业务运维、安全分析、安全管理、系统管理或审计角色。
	State           string     `json:"state"`                      // active 启用、disabled 停用、retired 永久退役。
	Domains         []string   `json:"domains"`                    // 授权观察域，空集合不允许读取业务对象。
	Permissions     []string   `json:"permissions"`                // 对所有已授权域采用同一组操作许可。
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`       // 可选截止时刻，到达即无效，不改变登记状态。
	AuthMethod      string     `json:"auth_method,omitempty"`      // 空值为本地登录，oidc 为单点登录，ldaps 为加密企业目录。
	Issuer          string     `json:"issuer,omitempty"`           // 仅供配置核对的固定身份服务地址，不随人员设置查询返回。
	ExternalSubject string     `json:"external_subject,omitempty"` // 签发方内稳定且区分大小写的主体号，不用邮箱或显示名代替。
}

// Source 属于单个企业，在本次经核验的请求内有效。产品额度按实例分别计算。
type Source struct {
	EnterpriseID      string     `json:"-"`                            // 由证书映射或受信后台上下文确定，配置不能指定。
	Revision          int64      `json:"-"`                            // 当前来源许可修订，身份、范围或限额变化时更新。
	ID                string     `json:"id"`                           // 企业内唯一的实例号。
	Name              string     `json:"name"`                         // 来源显示名。
	Owner             string     `json:"owner"`                        // 来源责任人或责任组。
	Kind              string     `json:"kind"`                         // product 代表产品，collector 代表区域采集器。
	Product           string     `json:"product,omitempty"`            // 产品类型，采集器为空。
	State             string     `json:"state"`                        // active、disabled 或 retired，退役不可恢复。
	Domains           []string   `json:"domains"`                      // 当前实例获准提交的观察域。
	CertificateSHA256 string     `json:"certificate_sha256,omitempty"` // 叶证书原始字节的 SHA-256 小写十六进制摘要。
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`         // 可选许可截止时刻，与证书有效期分别核对。
	MaxBodyBytes      int        `json:"max_body_bytes,omitempty"`     // 单件最大字节数，最高 1 MiB。
	ReplaySeconds     int        `json:"replay_seconds,omitempty"`     // 已约定的重投秒数，上限 365 天。
	MaxPending        int        `json:"max_pending,omitempty"`        // 待处理条数上限，最高一百万条。
	MaxPendingBytes   int64      `json:"max_pending_bytes,omitempty"`  // 待处理字节数上限，最高 1 TiB。
	RatePerSecond     int        `json:"rate_per_second,omitempty"`    // 每秒允许接收的新件数，最高十万。
}

// Scope 由服务端在每次业务调用时读取。回调只能读取，不得修改或在事务结束后用于授权。
type Scope struct {
	Restricted     bool     `json:"restricted,omitempty"`   // 恢复期间只开放已重新核准的查询。
	EnterpriseID   string   `json:"enterprise_id"`          // 账号所属的企业 UUID。
	EnterpriseName string   `json:"enterprise_name"`        // 企业显示名。
	PrincipalID    string   `json:"principal_id"`           // 本地账号的稳定主体号。
	Name           string   `json:"name"`                   // 账号显示名。
	Role           string   `json:"role"`                   // 已核准的角色，不能替代具体许可。
	Revision       int64    `json:"revision"`               // 本次授权采用的企业策略修订。
	Domains        []string `json:"domains"`                // 获准的观察域，查询和聚合均只能在此范围内进行。
	Permissions    []string `json:"permissions"`            // 明确获准的操作，不支持通配符。
	AuthMethod     string   `json:"auth_method,omitempty"`  // 本次会话实际采用的登录方式，空值表示本地。
	MFA            bool     `json:"mfa,omitempty"`          // 仅在签发方证明本次已按获准强度完成多因素核验时为真。
	RequiresMFA    bool     `json:"requires_mfa,omitempty"` // 因本次登录缺少多因素依据而收起部分高风险权限。
}

// Allows 只匹配明确授予的操作；空权限或未知操作不自动放行。
func (s Scope) Allows(permission string) bool {
	return permission != "" && slices.Contains(s.Permissions, permission)
}

// InDomain 核对对象是否在本次会话允许观察的域内，空集合不表示全域。
func (s Scope) InDomain(id string) bool {
	return id != "" && slices.Contains(s.Domains, id)
}
