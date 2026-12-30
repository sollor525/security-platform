package access

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sollor525/security-platform/internal/identity"
)

var (
	uuid        = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
	identifier  = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")
	fingerprint = regexp.MustCompile("^[a-f0-9]{64}$")
)

// validName 限制单个显示名称为 1～128 个有效字符，不允许控制字符或首尾空白。
func validName(name string) bool {
	return name != "" && name == strings.TrimSpace(name) && utf8.ValidString(name) &&
		utf8.RuneCountInString(name) <= 128 && strings.IndexFunc(name, unicode.IsControl) < 0
}

// validState 只接受明确的授权状态，未提供状态不能自动启用。
func validState(state string) bool {
	return state == "active" || state == "disabled" || state == "retired"
}

// validPermissions 按角色核对上限，不因角色自动补权限。系统管理和审计身份不继承业务资料的读取权。
func validPermissions(u User) bool {
	switch u.Role {
	case "operator", "analyst", "security_admin":
	case "auditor", "system_admin":
		if len(u.Domains) != 0 {
			return false
		}
	default:
		return false
	}
	seen := make(map[string]bool)
	for _, p := range u.Permissions {
		if seen[p] {
			return false
		}
		seen[p] = true
		switch p {
		case "audit.read":
			if u.Role != "auditor" {
				return false
			}
		case "settings.read":
			if u.Role != "system_admin" {
				return false
			}
		case "policy.approve", "report.review", "cases.review":
			if u.Role != "security_admin" {
				return false
			}
		case "inventory.read", "address.read", "incidents.read", "network.read", "reports.export", "cases.manage", "assistant.read", "layout.share",
			"analysis.read", "analysis.export", "analysis.evidence":
			if u.Role == "auditor" || u.Role == "system_admin" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// validSource 核对机器身份、入口和产品接收预算。关闭的产品允许先登记再补齐限额与证书。
func validSource(s Source) bool {
	if !validName(s.Owner) || (s.CertificateSHA256 != "" && !fingerprint.MatchString(s.CertificateSHA256)) ||
		(s.State == "active" && (s.CertificateSHA256 == "" || len(s.Domains) == 0)) {
		return false
	}
	if s.Kind == "collector" {
		return s.Product == "" && s.MaxBodyBytes == 0 && s.ReplaySeconds == 0 &&
			s.MaxPending == 0 && s.MaxPendingBytes == 0 && s.RatePerSecond == 0
	}
	if s.Kind != "product" || !identifier.MatchString(s.Product) ||
		s.MaxBodyBytes < 0 || s.MaxBodyBytes > 1<<20 || s.ReplaySeconds < 0 || s.ReplaySeconds > 365*86400 ||
		s.MaxPending < 0 || s.MaxPending > 1_000_000 || s.MaxPendingBytes < 0 || s.MaxPendingBytes > 1<<40 ||
		s.RatePerSecond < 0 || s.RatePerSecond > 100_000 {
		return false
	}
	return s.State != "active" || (s.MaxBodyBytes > 0 && s.MaxPendingBytes >= int64(s.MaxBodyBytes) &&
		s.MaxPending > 0 && s.RatePerSecond > 0 && s.ReplaySeconds > 0)
}

// validate 先在内存检查完整企业配置及其内部引用。只返回位置和原因，不把输入材料带到错误消息里。
func validate(c Config) error {
	if !uuid.MatchString(c.EnterpriseID) || c.EnterpriseID == "00000000-0000-0000-0000-000000000000" ||
		!validName(c.Name) || c.ExpectedRevision < 0 || c.ExpectedRevision == math.MaxInt64 {
		return fmt.Errorf("%w，企业编号、名称或预期修订无效", ErrInvalid)
	}
	if c.IdleMinutes <= 0 || c.MaxMinutes < c.IdleMinutes || c.MaxMinutes > math.MaxInt32 {
		return fmt.Errorf("%w，超时分钟数须为正整数且空闲时间不能超过会话总时长", ErrInvalid)
	}
	sites, domains := make(map[string]bool), make(map[string]bool)
	for i, site := range c.Sites {
		if !identifier.MatchString(site.ID) || sites[site.ID] || !validName(site.Name) ||
			!validName(site.Department) || !validName(site.Owner) || len(site.Domains) == 0 {
			return fmt.Errorf("%w，第 %d 个站点编号重复或资料不完整", ErrInvalid, i+1)
		}
		sites[site.ID] = true
		for _, d := range site.Domains {
			if !identifier.MatchString(d) || domains[d] {
				return fmt.Errorf("%w，第 %d 个站点存在无效或重复观察域", ErrInvalid, i+1)
			}
			domains[d] = true
		}
	}

	// 账号与来源共享企业内的主体编号，域授权只能引用当前配置中的登记域。
	principals := make(map[string]bool)
	valid := func(id, name, state string, grants []string) bool {
		if !identifier.MatchString(id) || principals[id] || !validName(name) || !validState(state) {
			return false
		}
		principals[id] = true
		seen := make(map[string]bool)
		for _, d := range grants {
			if !domains[d] || seen[d] {
				return false
			}
			seen[d] = true
		}
		return true
	}
	subjects := make(map[[2]string]bool)
	for i, u := range c.Users {
		if !valid(u.ID, u.Name, u.State, u.Domains) || !validPermissions(u) {
			return fmt.Errorf("%w，第 %d 个账号的身份、状态、授权域或角色许可无效", ErrInvalid, i+1)
		}
		// 整份配置里同一签发方的主体号只能绑定一次，停用和退役账号也占用原映射。
		if u.AuthMethod != "" || u.Issuer != "" || u.ExternalSubject != "" {
			key := [2]string{u.Issuer, u.ExternalSubject}
			if !identity.ValidBinding(u.AuthMethod, u.Issuer, u.ExternalSubject) || subjects[key] {
				return fmt.Errorf("%w，第 %d 个账号的外部身份绑定不完整、重复或格式无效", ErrInvalid, i+1)
			}
			subjects[key] = true
		}
		if password, ok := c.Passwords[u.ID]; ok && (u.AuthMethod != "" || u.State != "active" || !utf8.ValidString(password) ||
			len(password) < 12 || len(password) > 72 || strings.TrimSpace(password) == "") {
			return fmt.Errorf("%w，只有启用的本地账号能设置口令，需 12～72 字节且不能全为空白", ErrInvalid)
		}
	}
	// 此时仅人员已写入 principals，机器不能借独立口令输入创建登录身份。
	for id := range c.Passwords {
		if !principals[id] {
			return fmt.Errorf("%w，口令包含未登记的账号", ErrInvalid)
		}
	}
	certificates := make(map[string]bool)
	for i, s := range c.Sources {
		if !valid(s.ID, s.Name, s.State, s.Domains) || !validSource(s) || certificates[s.CertificateSHA256] {
			return fmt.Errorf("%w，第 %d 个来源的身份、范围、证书或接收预算无效", ErrInvalid, i+1)
		}
		if s.CertificateSHA256 != "" {
			certificates[s.CertificateSHA256] = true
		}
	}
	return nil
}
