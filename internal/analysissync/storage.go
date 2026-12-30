package analysissync

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/sollor525/security-platform/internal/strictjson"
)

const (
	maxSeen     = 262144            // 单个生产周期最多保留的确认索引条数，达到后停发，不淘汰旧身份。
	maxQueue    = 4 << 20           // 一页获准待发资料最多 4 MiB。
	stateName   = "checkpoint.json" // 受限位置和当前件的重投边界。
	pageName    = "pending.json"    // 已经通过来源适配和接收格式校验的一页原字节。
	journalName = "receipts.log"    // 只追加本周期已核实的回执及原字节摘要。
	partialName = ".sync.partial"   // 只在持有目录锁时写入，绝不直接作为已确认状态读取。
)

var errStorage = errors.New("断点目录、文件权限或持久化失败，请保留原目录核实，禁止重新初始化")
var errIntegrity = errors.New("断点、回执或来源配置不一致，请保留原目录与平台对账")

// checkpoint 只有全页确认后才修改 Cursor，未确认的原字节由 PageHash 固定。
type checkpoint struct {
	Binding  string          `json:"binding"`             // 当前来源配置及授权范围的摘要。
	Cursor   json.RawMessage `json:"cursor,omitempty"`    // 最后一个完整页面确认后的非敏感位置。
	Gaps     []string        `json:"gaps,omitempty"`      // 本次扫描已出现的来源限制，收到末页进度确认后清空。
	PageHash string          `json:"page_hash,omitempty"` // 非空时待发分页不得被重新查询的内容覆盖。
	Count    int             `json:"count"`               // 已写入断点的回执条数。
	Chain    string          `json:"chain"`               // 回执链末尾摘要，校验恢复时是否有缺失。
	Current  *attempt        `json:"current,omitempty"`   // 本次尝试前先持久化，重启不得延长时限。
}

// attempt 只指向已写入待发页的一件，任何时刻最多一件可能处于接收结果未知状态。
type attempt struct {
	EventID   string    `json:"event_id"`   // 本次生产周期的交付号。
	Digest    string    `json:"digest"`     // 逐件提交的原字节摘要。
	Start     time.Time `json:"start"`      // 首次尝试之前的本机世界时。
	Deadline  time.Time `json:"deadline"`   // 取首次协商重投期限和本地许可的较早截止。
	NotBefore time.Time `json:"not_before"` // 退避或服务端要求等待到的时刻。
	Tries     int       `json:"tries"`      // 已开始的发送次数，含结果未知的尝试。
}

// queuedPage 是一次不可变的受限分页，不含产品查询票据或登录信息。
type queuedPage struct {
	Events []json.RawMessage `json:"events"` // 逐件发送的精确 JSON 字节。
	Next   json.RawMessage   `json:"next"`   // 全页确认后才能使用的下一位置。
	Done   bool              `json:"done"`   // 该页是否为一次轮询的末页。
	Gaps   []string          `json:"gaps"`   // 仅本页的覆盖缺口代码。
}

// confirmation 每个已确认的交付号只占一条，保留平台回执供对账。
type confirmation struct {
	EventID    string    `json:"event_id"`    // 已核准的稳定交付号。
	Digest     string    `json:"digest"`      // 仅重读到相同字节时允许本地跳过。
	ReceiptID  string    `json:"receipt_id"`  // 首次持久受理的回执编号。
	ReceivedAt time.Time `json:"received_at"` // 平台首次持久受理时刻。
}

// store 生命周期内持有专用目录锁。每次开机读一遍回执，后续逐件追加，不反复改写整个历史。
type store struct {
	dir     *os.File          // 只在持锁期间使用的本机目录。
	journal *os.File          // 当前生产周期的追加式回执文件。
	state   checkpoint        // 最近持久断点的内存副本。
	seen    map[string]string // 已交付身份到原始摘要的索引，最多 maxSeen 项。
}

// sum 用固定长度十六进制摘要核对规范化配置、断点和已发送字节。
func sum(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// lockDirectory 在读写分页断点或应用原件前独占专用目录。已有目录必须由当前账号独享，调用方负责关闭。
func lockDirectory(path string, create bool) (*store, error) {
	if path == "" {
		return nil, errStorage
	}
	if create {
		if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, errStorage
		}
	}
	dir, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errStorage
	}
	s := &store{dir: dir}
	if syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, errors.Join(errors.New("本机断点目录已被占用或无法加锁"), s.close())
	}
	info, err := dir.Stat()
	if err != nil || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.Join(errStorage, s.close())
	}
	return s, nil
}

// syncParent 首次写入前先确保专用目录自身的创建已持久化，不能只有目录内的文件同步成功。
func syncParent(path string) error {
	parent, err := os.Open(filepath.Dir(filepath.Clean(path)))
	if err != nil || errors.Join(parent.Sync(), parent.Close()) != nil {
		return errStorage
	}
	return nil
}

// openStore 在任何分页请求前锁定目录，核实本周期的位置和已确认索引。
func openStore(path, binding string) (*store, error) {
	s, err := lockDirectory(path, true)
	if err != nil {
		return nil, err
	}
	s.seen = make(map[string]string)
	if err := s.load(path, binding); err != nil {
		return nil, errors.Join(err, s.close())
	}
	return s, nil
}

// load 新目录只能从空状态开始。已有任何文件时必须能完整读回原断点，不能把损坏解释成首次启动。
func (s *store) load(path, binding string) error {
	_, err := s.dir.Readdirnames(1)
	if errors.Is(err, io.EOF) {
		if err := syncParent(path); err != nil {
			return err
		}
		s.state = checkpoint{Binding: binding, Chain: binding}
		s.journal, err = s.file(journalName, os.O_RDWR|os.O_CREATE|os.O_EXCL|os.O_APPEND)
		if err != nil || s.journal.Sync() != nil {
			return errStorage
		}
		return s.save()
	}
	if err != nil {
		return errStorage
	}
	if _, err := s.read(stateName, 16<<10, &s.state); err != nil {
		return err
	}
	if s.state.Binding != binding || s.state.Count < 0 || s.state.Count > maxSeen ||
		s.state.Current != nil && s.state.PageHash == "" {
		return errIntegrity
	}
	s.journal, err = s.file(journalName, os.O_RDWR|os.O_APPEND)
	if err != nil {
		return errStorage
	}
	return s.verifyJournal()
}

// close 先关闭回执文件再释放目录锁，资源错误对上报统一转换为安全提示。
func (s *store) close() error {
	var err error
	if s.journal != nil {
		err = s.journal.Close()
	}
	if errors.Join(err, s.dir.Close()) != nil {
		return errStorage
	}
	return nil
}

// file 在持锁目录下打开固定文件，拒绝链接、设备和其他账号可访问的文件。
func (s *store) file(name string, flags int) (*os.File, error) {
	fd, err := syscall.Openat(int(s.dir.Fd()), name, flags|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, errStorage
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		if f.Close() != nil {
			return nil, errStorage
		}
		return nil, errStorage
	}
	return f, nil
}

// read 在限长范围内先核对摘要，再严格解释单个对象，任何失配都暂停同步。
func (s *store) read(name string, limit int, v any) (string, error) {
	f, err := s.file(name, os.O_RDONLY)
	if err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit+66)))
	if errors.Join(err, f.Close()) != nil {
		return "", errStorage
	}
	digest, body, found := bytes.Cut(data, []byte("\n"))
	if !found || len(body) > limit || string(digest) != sum(body) || strictjson.Decode(body, v) != nil {
		return "", errIntegrity
	}
	return string(digest), nil
}

// write 在同目录完成写入、同步、替换和目录同步，失败时绝不依据未确认的临时文件前移。
func (s *store) write(name string, v any, limit int) (string, error) {
	data, err := json.Marshal(v)
	if err != nil || len(data) > limit {
		return "", errors.New("单页或断点内容超限，未推进读取位置")
	}
	digest := sum(data)
	f, err := s.file(partialName, os.O_WRONLY|os.O_CREATE)
	if err != nil {
		return "", err
	}
	if err = f.Truncate(0); err == nil {
		_, err = f.WriteString(digest + "\n")
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if errors.Join(err, f.Close()) != nil {
		return "", errStorage
	}
	fd := int(s.dir.Fd())
	if syscall.Renameat(fd, partialName, fd, name) != nil || s.dir.Sync() != nil {
		return "", errStorage
	}
	return digest, nil
}

// save 在发送前或收到准确回执后写入小型断点，重投时不重写整页。
func (s *store) save() error {
	_, err := s.write(stateName, s.state, 16<<10)
	return err
}

// verifyJournal 回放同周期的完整回执链，仅允许最后一件已写回执而尚未来得及替换断点的中断。
func (s *store) verifyJournal() error {
	reader := bufio.NewReaderSize(s.journal, 1024)
	chain := s.state.Binding
	if s.state.Count == 0 && s.state.Chain != chain {
		return errIntegrity
	}
	for {
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, io.EOF) && len(line) == 0 {
			break
		}
		if err != nil || len(s.seen) >= maxSeen {
			return errIntegrity
		}
		hash, data, ok := bytes.Cut(line[:len(line)-1], []byte(" "))
		var a confirmation
		if !ok || strictjson.Decode(data, &a) != nil || a.EventID == "" || a.ReceiptID == "" || a.ReceivedAt.IsZero() ||
			len(a.Digest) != 64 || s.seen[a.EventID] != "" || string(hash) != sum(append([]byte(chain), data...)) {
			return errIntegrity
		}
		chain = string(hash)
		s.seen[a.EventID] = a.Digest
		if len(s.seen) == s.state.Count && chain != s.state.Chain {
			return errIntegrity
		}
		if len(s.seen) > s.state.Count {
			current := s.state.Current
			if len(s.seen) != s.state.Count+1 || current == nil || current.EventID != a.EventID || current.Digest != a.Digest {
				return errIntegrity
			}
		}
	}
	if len(s.seen) < s.state.Count {
		return errIntegrity
	}
	if len(s.seen) > s.state.Count {
		s.state.Count, s.state.Chain, s.state.Current = len(s.seen), chain, nil
		return s.save()
	}
	return nil
}

// confirm 先持久记录一次已核对回执，再允许发送下一件。若替换时崩溃，由回执链恢复本次确认。
func (s *store) confirm(a confirmation) error {
	data, err := json.Marshal(a)
	if err != nil {
		return errIntegrity
	}
	hash := sum(append([]byte(s.state.Chain), data...))
	if _, err := s.journal.Write(append(append([]byte(hash+" "), data...), '\n')); err != nil || s.journal.Sync() != nil {
		return errStorage
	}
	s.seen[a.EventID] = a.Digest
	s.state.Count, s.state.Chain, s.state.Current = len(s.seen), hash, nil
	return s.save()
}
