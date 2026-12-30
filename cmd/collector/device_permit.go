package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"
	"time"

	"github.com/sollor525/security-platform/internal/regional"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// devicePermit 是区域管理员单独下发的本地许可。只有专用队列中的批准摘要可上送。
type devicePermit struct {
	Enabled    bool             `json:"enabled"`     // 只有明确启用才可读取或交付。
	PlanSHA256 string           `json:"plan_sha256"` // queue init 给出的完整规范化计划摘要。
	ValidUntil time.Time        `json:"valid_until"` // 世界时截止，不含这一时刻，可在原授权范围内续期。
	Devices    []approvedDevice `json:"devices"`     // 每个计划最多 256 台，按明确列表逐台绑定，不自动发现。
}

// approvedDevice 确认该管理端点只代表本台设备。采集器不会向中心发送设备地址或认证材料。
type approvedDevice struct {
	DeviceID     string         `json:"device_id"`              // 同域台账设备号。
	DeviceEpoch  string         `json:"device_epoch"`           // 此次设备生命周期。
	EndpointRef  string         `json:"endpoint_ref"`           // 与计划中的管理端点引用一致。
	IdentityRef  string         `json:"identity_ref"`           // 与计划中的专用只读身份一致。
	Address      string         `json:"address"`                // 明确批准的数字 IP 和非零端口，不含 URL 或路径。
	ServerSHA256 string         `json:"server_sha256"`          // 设备服务端叶证书原始 DER 字节摘要。
	ClientSHA256 string         `json:"client_sha256"`          // 此设备认可的采集身份叶证书摘要。
	CAFile       string         `json:"ca_file"`                // 此设备专用信任根文件。
	CertFile     string         `json:"cert_file"`              // 设备只读客户端证书文件，与中心身份分开配置。
	KeyFile      string         `json:"key_file"`               // 对应客户端私钥，当前用户独占。
	ModuleSet    string         `json:"module_set"`             // 管理员核实的运行数据所属 YANG 模块集名称。
	ClockSchema  string         `json:"clock_schema,omitempty"` // 只在采样累计字节时批准读取设备启动时刻的模型版本。
	Ports        []approvedPort `json:"ports"`                  // 本设备允许查询的接口，不接受通配符。
}

// approvedPort 需同时核对台账、设备公布的名称和接口序号，防止接口重建后沿用旧含义。
type approvedPort struct {
	PortID    string   `json:"port_id"`    // 本域接口编号。
	PortEpoch string   `json:"port_epoch"` // 接口生命周期，必须与计划一致。
	Name      string   `json:"name"`       // 设备侧接口名，最多 128 字节，路径分隔符会被转义。
	Index     int32    `json:"if_index"`   // 同一设备上唯一的正整数接口序号。
	Items     []string `json:"items"`      // 本接口上每类获准读数只列一项。
}

// pollTask 持有本进程已核准的一项读取。多项只共享同一台设备的只读传输设置。
type pollTask struct {
	item      regional.Item // 决定设备、生命周期、方向和获准指标。
	address   string        // 校验过的固定数字端点。
	moduleSet string        // 固定模型集，不能从设备响应扩充。
	port      approvedPort  // 精确到一个接口。
	client    sendRequest   // 不使用代理、不跟随跳转，每条请求独立验证双方证书。
}

// fileStamp 为本次运行绑定一个未变更的常规文件，不持有文件句柄。
type fileStamp struct {
	path string      // 本进程核对时的文件路径。
	info os.FileInfo // 打开时的文件身份、大小和内容修改时刻。
}

var (
	deviceDigest      = regexp.MustCompile("^[0-9a-f]{64}$")
	deviceSet         = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
	deviceName        = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$")
	errNoClientAuth   = errors.New("对方没有请求采集器证书")
	errServerIdentity = errors.New("设备证书与已核准的端点身份不一致")
	errPermitChanged  = errors.New("计划、许可或证书已变更或失效，请核实后重新执行")
)

// unchanged 检查替换、原地修改和权限变化。运行期间修改文件会终止本次授权，不自动换用新内容。
func (s fileStamp) unchanged() bool {
	info, err := os.Lstat(s.path)
	return err == nil && os.SameFile(s.info, info) && s.info.Size() == info.Size() && s.info.Mode() == info.Mode() &&
		s.info.ModTime().Equal(info.ModTime()) &&
		s.info.Sys().(*syscall.Stat_t).Ctim == info.Sys().(*syscall.Stat_t).Ctim
}

// deviceFile 在打开后核对同一个文件身份。只接收普通文件，许可和私钥必须由当前用户独占。
func deviceFile(path string, private bool) ([]byte, fileStamp, error) {
	var stamp fileStamp
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, stamp, err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, stamp, errors.Join(err, f.Close())
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 ||
		private && (st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || info.Mode().Perm()&0077 != 0) {
		return nil, stamp, errors.Join(errors.New("设备配置须为不可由他人写入的普通文件，许可和私钥须由当前用户独占"), f.Close())
	}
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, stamp, err
	}
	stamp = fileStamp{path: path, info: info}
	if len(data) == 0 || len(data) > 1<<20 || !stamp.unchanged() {
		return nil, stamp, errors.New("设备配置为空、超过 1 MiB 或读取期间发生变化")
	}
	return data, stamp, nil
}

// loadPermit 核对本地许可和计划摘要。返回的绑定摘要只排除截止时刻，续期不能改变目标、身份或读数范围。
func loadPermit(path, planHash string) (devicePermit, fileStamp, string, error) {
	var p devicePermit
	data, stamp, err := deviceFile(path, true)
	if err != nil {
		return p, stamp, "", fmt.Errorf("读取设备许可失败，%w", err)
	}
	if strictjson.Decode(data, &p) != nil || !p.Enabled || p.PlanSHA256 != planHash ||
		p.ValidUntil.Location() != time.UTC || !time.Now().Before(p.ValidUntil) || len(p.Devices) == 0 || len(p.Devices) > 256 {
		return p, stamp, "", errors.New("设备许可已停用、已到期、计划不符或格式错误")
	}
	sameScope := p
	sameScope.ValidUntil = time.Time{}
	hash, err := fingerprint(sameScope)
	return p, stamp, hash, err
}

// deliveryPermit 只为一次交接保存许可身份，排队期间续期也不能延长本次请求。
type deliveryPermit struct {
	path       string    // 人工队列为空，设备队列必须指定私有许可文件。
	file       fileStamp // 取出队首时的许可文件，原地改写与替换均使本次交接失效。
	plan       string    // 已核准计划的摘要。
	scope      string    // 本队列绑定的设备和读数范围摘要。
	validUntil time.Time // 本次请求最迟截止时刻，不含该时刻。
}

// allowDelivery 在取出队首的同一把锁内绑定原许可。人工队列不能被重新标注为设备读数。
func (q offlineQueue) allowDelivery(p *deliveryPermit) error {
	if p == nil {
		return errors.New("缺少交接许可检查")
	}
	if q.Poll == nil && p.path == "" {
		return nil
	}
	if q.Poll == nil || p.path == "" {
		return errors.New("设备采样队列必须指定 -permit，人工队列不得指定")
	}
	grant, file, hash, err := loadPermit(p.path, q.PlanSHA256)
	if err != nil {
		return err
	}
	if hash != q.Poll.Scope {
		return errors.New("当前许可与待交设备采样范围不一致")
	}
	p.file, p.plan, p.scope, p.validUntil = file, q.PlanSHA256, hash, grant.ValidUntil
	return nil
}

// allowed 在握手后交接前重新核实截止、文件及范围。即使停用后恢复了相同内容，原请求也必须作废。
func (p deliveryPermit) allowed() bool {
	if p.path == "" {
		return true
	}
	if !p.file.unchanged() || !time.Now().Before(p.validUntil) {
		return false
	}
	grant, _, scope, err := loadPermit(p.path, p.plan)
	return err == nil && scope == p.scope && grant.ValidUntil.Equal(p.validUntil) && p.file.unchanged()
}

// transport 只接受数字单播或回环端点。信任根、两端叶证书和只读身份均由许可确定，任何一项不符都拒绝读取。
func (d approvedDevice) transport(base string) (sendRequest, []fileStamp, error) {
	addr, err := netip.ParseAddrPort(d.Address)
	if err != nil || addr.String() != d.Address || addr.Port() == 0 || addr.Addr().Zone() != "" || addr.Addr().Is4In6() ||
		(!addr.Addr().IsGlobalUnicast() && !addr.Addr().IsLoopback()) || !deviceDigest.MatchString(d.ServerSHA256) ||
		!deviceDigest.MatchString(d.ClientSHA256) || d.ServerSHA256 == d.ClientSHA256 {
		return nil, nil, errors.New("请提供单台设备的数字管理地址、非零端口与两端独立的证书摘要")
	}
	var materials [3][]byte
	var stamps []fileStamp
	for i, path := range []string{d.CAFile, d.CertFile, d.KeyFile} {
		if !filepath.IsAbs(path) {
			path = filepath.Join(base, path)
		}
		data, stamp, err := deviceFile(path, i == 2)
		if err != nil {
			return nil, nil, fmt.Errorf("读取设备认证材料失败，%w", err)
		}
		materials[i], stamps = data, append(stamps, stamp)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(materials[0]) {
		return nil, nil, errors.New("设备信任根文件没有有效证书")
	}
	pair, err := tls.X509KeyPair(materials[1], materials[2])
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(pair.Certificate[0])) != d.ClientSHA256 {
		return nil, nil, errors.New("设备只读证书、私钥或身份摘要不一致")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
		time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, nil, errors.New("设备只读身份需要有效的客户端认证证书")
	}
	// 仅在标准证书链及 IP 地址验证成功后比对叶证书，不能用摘要替代信任根。
	verify := func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || fmt.Sprintf("%x", sha256.Sum256(state.PeerCertificates[0].Raw)) != d.ServerSHA256 {
			return errServerIdentity
		}
		if time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
			return errNoClientAuth
		}
		return nil
	}
	return fixedTransport(addr, roots, pair, verify), stamps, nil
}

// tasks 将许可与区域计划求交集。任意项重复、无法核对或不属于适配范围时整份拒绝，校验通过前不发网络请求。
func (p devicePermit) tasks(plan regional.Config, base string) ([]pollTask, []fileStamp, error) {
	allowed := make(map[string]regional.Item, len(plan.Items))
	for _, item := range plan.Items {
		allowed[item.ID] = item
	}
	var tasks []pollTask
	var files []fileStamp
	devices, endpoints, addresses := map[string]bool{}, map[string]bool{}, map[string]bool{}
	identities := map[string]string{}
	for _, d := range p.Devices {
		if devices[d.DeviceID] || endpoints[d.EndpointRef] || addresses[d.Address] || !deviceSet.MatchString(d.ModuleSet) ||
			len(d.Ports) == 0 || len(d.Ports) > plan.MaxReadings || identities[d.IdentityRef] != "" && identities[d.IdentityRef] != d.ClientSHA256 {
			return nil, nil, errors.New("设备、管理端点、身份或模型集不唯一，或接口清单为空或超限")
		}
		devices[d.DeviceID], endpoints[d.EndpointRef], addresses[d.Address] = true, true, true
		identities[d.IdentityRef] = d.ClientSHA256
		client, stamps, err := d.transport(base)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, stamps...)
		ports, names, indexes := map[string]bool{}, map[string]bool{}, map[int32]bool{}
		hasCounter := false
		for _, port := range d.Ports {
			if ports[port.PortID] || names[port.Name] || indexes[port.Index] || port.Index <= 0 || len(port.Name) > 128 ||
				!deviceName.MatchString(port.Name) || len(port.Items) == 0 || len(port.Items) > 3 {
				return nil, nil, errors.New("请为每个接口指定唯一名称、正整数序号和明确的采集项")
			}
			ports[port.PortID], names[port.Name], indexes[port.Index] = true, true, true
			seen := map[string]bool{}
			for _, id := range port.Items {
				i, ok := allowed[id]
				if !ok || i.Capability != "ready" || i.Protocol != "restconf" || i.Version != "8040" || i.Schema != "ietf-interfaces-2018-02-20" ||
					i.DeviceID != d.DeviceID || i.DeviceEpoch != d.DeviceEpoch || i.EndpointRef != d.EndpointRef || i.IdentityRef != d.IdentityRef ||
					i.PortID != port.PortID || i.PortEpoch != port.PortEpoch || (i.Metric != "link" && i.Metric != "counter") ||
					seen[i.Metric+i.Direction] || len(tasks) >= plan.MaxReadings {
					return nil, nil, errors.New("采集项与批准的设备、接口、方向、身份、模型或计划预算不符")
				}
				delete(allowed, id)
				seen[i.Metric+i.Direction] = true
				hasCounter = hasCounter || i.Metric == "counter"
				tasks = append(tasks, pollTask{item: i, address: d.Address, moduleSet: d.ModuleSet, port: port, client: client})
			}
		}
		if hasCounter && d.ClockSchema != "ietf-system-2014-08-06" || !hasCounter && d.ClockSchema != "" {
			return nil, nil, errors.New("只有字节计数采样需要且必须明确批准启动时刻模型")
		}
	}
	return tasks, files, nil
}
