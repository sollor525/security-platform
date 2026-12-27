package retention

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/regional"
)

// hot 持有一项已加锁资料。切换到归档后只保留摘要和归档号，原始身份始终由原表约束。
type hot struct {
	body      []byte // 当前热副本，已释放时为空。
	digest    []byte // 接收时的摘要，禁止随归档或恢复更新。
	archiveID string // 已释放时指向本企业对应归档。
}

// manifest 描述一份与原资料一一对应的受保护密文，读取后必须逐项验证。
type manifest struct {
	id       string // 系统分配的归档编号。
	domain   string // 建档时核对过的观察域。
	revision int64  // 当时保留策略修订。
	size     int    // 原正文实际字节数。
	digest   []byte // 建档时独立计算的摘要。
	data     []byte // 包含随机数和认证标签的密文，不允许写入返回值或日志。
}

var errVerification = fmt.Errorf("%w，归档、身份或原件读回验证失败", access.ErrConflict)

// loadHot 同时锁定原始资料和核验任务，避免复核和切换之间出现新的占用。未知类别绝不退化为通用 SQL。
func loadHot(ctx context.Context, tx pgx.Tx, r Request) (hot, error) {
	var statement string
	switch r.Category {
	case "original":
		statement = `SELECT e.original,e.digest,COALESCE(e.retention_archive::text,'')
			FROM security_platform.connector_events e JOIN security_platform.connector_jobs j USING(receipt_id)
			WHERE e.enterprise_id=$1 AND e.receipt_id=$2 FOR UPDATE OF e,j`
	case "summary":
		statement = `SELECT reading,digest,COALESCE(retention_archive::text,'') FROM security_platform.regional_history
			WHERE enterprise_id=$1 AND domain_id=split_part($2,'/',2) AND item_id=split_part($2,'/',3)
			AND observation_id=split_part($2,'/',4) FOR UPDATE`
	default:
		return hot{}, access.ErrForbidden
	}
	var h hot
	err := tx.QueryRow(ctx, statement, r.EnterpriseID, r.Ref).Scan(&h.body, &h.digest, &h.archiveID)
	if errors.Is(err, pgx.ErrNoRows) {
		return hot{}, access.ErrConflict
	}
	return h, err
}

// matches 分别核对原件和规范化区域摘要的接收凭据。数据库保存 JSON 时会调整键顺序，须按接收方式重新编码。
func matches(category string, body, digest []byte) bool {
	if len(body) == 0 || len(body) > 1<<20 {
		return false
	}
	if category == "summary" {
		var reading regional.Reading
		if err := json.Unmarshal(body, &reading); err != nil {
			return false
		}
		normalized, err := json.Marshal(reading)
		if err != nil {
			return false
		}
		body = normalized
	}
	sum := sha256.Sum256(body)
	return bytes.Equal(sum[:], digest)
}

// binding 用标准认证加密将企业、归属、证据编号和保留依据绑定到正文，避免把其他资料的密文替换到当前清单。
func (m manifest) binding(r Request) []byte {
	return []byte(fmt.Sprintf("archive-v1|%s|%s|%s|%s|%d|%d|%x", r.EnterpriseID, r.Category, r.Ref, m.domain, m.revision, m.size, m.digest))
}

// seal 仅建立密文和清单。采用标准库自动生成并附带随机数的 AES-GCM，写入成功不代表已经独立读回。
func seal(ctx context.Context, tx pgx.Tx, r Request, i Item, h hot, box cipher.AEAD) error {
	if !i.CanArchive {
		return access.ErrConflict
	}
	if !matches(r.Category, h.body, h.digest) {
		return errVerification
	}
	sum := sha256.Sum256(h.body)
	m := manifest{domain: i.Domain, revision: r.ExpectedRevision, size: len(h.body), digest: sum[:]}
	data := box.Seal(nil, nil, h.body, m.binding(r))
	_, err := tx.Exec(ctx, `INSERT INTO security_platform.retention_archives
		(enterprise_id,category,ref,domain_id,policy_revision,raw_size,digest,ciphertext) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		r.EnterpriseID, r.Category, r.Ref, m.domain, m.revision, m.size, m.digest, data)
	return err
}

// open 重新读取并验证归档的身份、完整性、长度和接收凭据。仍有热副本时还须逐字相同。
func (m manifest) open(r Request, i Item, h hot, box cipher.AEAD) ([]byte, error) {
	if m.domain != i.Domain || i.Released != (h.archiveID != "") || i.Released && h.archiveID != m.id {
		return nil, errVerification
	}
	data, err := box.Open(nil, nil, m.data, m.binding(r))
	if err != nil {
		return nil, errVerification
	}
	sum := sha256.Sum256(data)
	if len(data) != m.size || !bytes.Equal(sum[:], m.digest) || !matches(r.Category, data, h.digest) ||
		!i.Released && !bytes.Equal(h.body, data) {
		return nil, errVerification
	}
	return data, nil
}

// switchCopy 只切换已经核实的正文列和取回引用。原始标识、接收摘要、回执及历史关系始终不改动。
func switchCopy(ctx context.Context, tx pgx.Tx, r Request, m manifest, data []byte) error {
	var id any
	if r.Action == "release" {
		id = m.id
		data = nil
	}
	statement := `UPDATE security_platform.connector_events SET original=$3,retention_archive=$4
		WHERE enterprise_id=$1 AND receipt_id=$2`
	if r.Category == "summary" {
		statement = `UPDATE security_platform.regional_history SET reading=$3,retention_archive=$4
			WHERE enterprise_id=$1 AND domain_id=split_part($2,'/',2) AND item_id=split_part($2,'/',3)
			AND observation_id=split_part($2,'/',4)`
	}
	tag, err := tx.Exec(ctx, statement, r.EnterpriseID, r.Ref, data, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return access.ErrConflict
	}
	_, err = tx.Exec(ctx, `UPDATE security_platform.retention_archives
		SET released_at=CASE WHEN $3 THEN clock_timestamp() END WHERE enterprise_id=$1 AND archive_id=$2`,
		r.EnterpriseID, m.id, r.Action == "release")
	return err
}

// archive 每次操作只处理一个正文。独立验证和释放必须分开调用，释放时仍要重新读回，不沿用旧的验证结论。
func archive(ctx context.Context, tx pgx.Tx, r Request, key []byte, days int) error {
	block, err := aes.NewCipher(key)
	if err != nil {
		return access.ErrInvalid
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return errVerification
	}
	h, err := loadHot(ctx, tx, r)
	if err != nil {
		return err
	}
	items, _, err := review(ctx, tx, r, days)
	if err != nil {
		return err
	}
	if len(items) != 1 {
		return access.ErrConflict
	}
	i := items[0]
	if r.Action == "archive" {
		return seal(ctx, tx, r, i, h, box)
	}
	if !i.Archived || r.Action == "release" && !i.CanRelease || r.Action == "restore" && !i.Released {
		return access.ErrConflict
	}
	var m manifest
	err = tx.QueryRow(ctx, `SELECT archive_id::text,domain_id,policy_revision,raw_size,digest,ciphertext
		FROM security_platform.retention_archives WHERE enterprise_id=$1 AND category=$2 AND ref=$3 FOR UPDATE`,
		r.EnterpriseID, r.Category, r.Ref).Scan(&m.id, &m.domain, &m.revision, &m.size, &m.digest, &m.data)
	if err != nil {
		return err
	}
	data, err := m.open(r, i, h, box)
	if err != nil {
		return err
	}
	if r.Action == "verify" {
		_, err = tx.Exec(ctx, `UPDATE security_platform.retention_archives SET verified_at=clock_timestamp(),verified_by=session_user
			WHERE enterprise_id=$1 AND archive_id=$2`, r.EnterpriseID, m.id)
		return err
	}
	return switchCopy(ctx, tx, r, m, data)
}
