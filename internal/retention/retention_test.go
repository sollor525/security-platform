package retention

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// example 使用交付的分类保留样例，不得出现任何键材料。
func example(t *testing.T) Request {
	t.Helper()
	body, err := os.ReadFile("../../examples/retention.json")
	if err != nil {
		t.Fatal(err)
	}
	var r Request
	if err := strictjson.Decode(body, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// TestInput 检查期限、引用、操作和独立密钥边界。
func TestInput(t *testing.T) {
	r := example(t)
	if err := r.validate(nil); err != nil || len(r.Days) != len(categories) {
		t.Fatalf("示例策略不完整 %v", err)
	}
	for _, invalid := range []Request{
		{Action: "configure", Days: map[string]int{"original": 0}},
		{Action: "configure", Days: map[string]int{"audit": 36501}},
		{Action: "configure", Days: map[string]int{"unknown": 5}},
		{Action: "verify", Category: "original", Ref: "id"},
		{Action: "hold", Category: "summary", Ref: "*"},
		{Action: "unhold", Category: "audit", Ref: "id"},
		{Action: "release", Category: "summary"},
		{Action: "review", Category: "asset", Ref: "id", After: "other"},
	} {
		if !errors.Is(invalid.validate(nil), access.ErrInvalid) {
			t.Fatalf("接受了错误的 %s 请求", invalid.Action)
		}
	}
	if err := r.validate(make([]byte, 32)); !errors.Is(err, access.ErrInvalid) {
		t.Fatal("策略配置不得传入归档密钥")
	}
}

// TestEligibility 重投保护长于常规期限时取较晚者，所有保护条件都满足以后仍要独立读回。
func TestEligibility(t *testing.T) {
	now := time.Now().UTC()
	until := now.Add(time.Hour)
	i := Item{Category: "original", RecordedAt: now.Add(-48 * time.Hour), ReplayUntil: &until, HotBytes: 16}
	i.evaluate(1, "", now)
	if i.CanArchive || i.DueAt == nil || !i.DueAt.Equal(until) || !slices.Contains(i.BlockedBy, "replay_period") {
		t.Fatal("原件被提前释放")
	}
	i.evaluate(0, "", until)
	if i.CanArchive || !slices.Contains(i.BlockedBy, "no_policy") {
		t.Fatal("缺少分类策略的资料应受保护")
	}
	i.evaluate(1, "", until)
	if !i.CanArchive || i.CanRelease {
		t.Fatal("重投期结束后只允许建档")
	}
	i.Archived = true
	i.evaluate(1, "", until)
	if i.CanArchive || i.CanRelease {
		t.Fatal("不能重复建档或跳过读回")
	}
	i.Verified = true
	i.evaluate(1, "pending_review", until)
	if i.CanRelease {
		t.Fatal("待复核资料不能被释放")
	}
	i.Held = true
	i.evaluate(1, "", until)
	if i.CanRelease {
		t.Fatal("保全未生效")
	}
}

// TestManifestBinding 即使拥有同一密钥，交换资料身份、错误摘要和损坏的副本也不能通过读回。
func TestManifestBinding(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	r := Request{EnterpriseID: example(t).EnterpriseID, Category: "original", Ref: "source-A"}
	i := Item{Domain: "east-prod"}
	data := []byte("synthetic")
	sum := sha256.Sum256(data)
	h := hot{body: data, digest: sum[:]}
	m := manifest{domain: i.Domain, revision: 1, size: len(data), digest: sum[:]}
	m.data = box.Seal(nil, nil, data, m.binding(r))
	if _, err := m.open(r, i, h, box); err != nil {
		t.Fatal(err)
	}
	moved := r
	moved.Ref = "source-B"
	if _, err := m.open(moved, i, h, box); !errors.Is(err, errVerification) {
		t.Fatal("未识别归档引用被替换")
	}
	changed := h
	changed.digest = make([]byte, 32)
	if _, err := m.open(r, i, changed, box); !errors.Is(err, errVerification) {
		t.Fatal("未核对接收摘要")
	}
	m.data[0] ^= 1
	if _, err := m.open(r, i, h, box); !errors.Is(err, errVerification) {
		t.Fatal("未识别密文变化")
	}
}
