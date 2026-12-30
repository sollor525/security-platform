package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/sollor525/security-platform/internal/regional"
)

// localResponse 只在进程内接收测试请求，返回指定的本机替身结果，不打开网络连接。
type localResponse func(*http.Request) (*http.Response, error)

// send 用本次测试提供的返回值代替真实中心。调用后关闭请求体，模拟传输层的资源边界。
func (reply localResponse) send(req *http.Request, _ func() bool) (*http.Response, error) {
	defer req.Body.Close()
	return reply(req)
}

// TestDeliveryBoundary 拒绝主机名、非回环地址、URL 及隐式端口。合法地址也须显式提供本地证书材料。
func TestDeliveryBoundary(t *testing.T) {
	dir := t.TempDir()
	args := []string{"deliver", "-to", "", "-ca", dir, "-cert", "cert.pem", "-key", "key.pem", samplePlan, dir}
	for _, target := range []string{
		"", "localhost:9443", "0.0.0.0:9443", "[::]:9443", "[::1%lo]:9443", "192.0.2.1:9443", "[2001:db8::1]:9443",
		"127.0.0.1", "127.0.0.1:0", "[::1]:0", "127.0.0.1:65536", "https://127.0.0.1:9443", "127.0.0.1:9443/other",
	} {
		args[2] = target
		if err := run(args, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "回环地址") {
			t.Fatalf("非法目标 %q 未在读取证书前被拒绝，错误 %v", target, err)
		}
	}
	for _, target := range []string{"127.0.0.1:9443", "[::1]:9443"} {
		args[2] = target
		if err := run(args, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "常规证书") {
			t.Fatalf("合法目标 %q 未检查常规证书文件，错误 %v", target, err)
		}
	}
	for _, index := range []int{4, 6, 8} {
		missing := append([]string(nil), args...)
		missing[index] = ""
		if err := run(missing, nil, io.Discard); err == nil || err.Error() != deliverUsage {
			t.Fatalf("材料缺失仍受理，错误 %v", err)
		}
	}
	if err := run(append(args, "extra-body"), nil, io.Discard); err == nil {
		t.Fatal("接受了额外的提交正文")
	}
	args[4] = filepath.Join(dir, "fixture.pem")
	for _, body := range [][]byte{[]byte("invalid"), bytes.Repeat([]byte{'X'}, 1<<20+1)} {
		if err := os.WriteFile(args[4], body, 0600); err != nil {
			t.Fatal(err)
		}
		if err := run(args, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "签发机构") {
			t.Fatal("无效或超限的信任材料未被拒绝")
		}
	}
}

// TestDeliveryAcknowledgement 对同一队首模拟断连、拒收、跳转和错误回执，只有完整确认后才允许推进一批。
func TestDeliveryAcknowledgement(t *testing.T) {
	dir, b, r := sampleQueue(t, "65536")
	var plan regional.Config
	if err := readPlan(samplePlan, &plan); err != nil {
		t.Fatal(err)
	}
	first := queueBytes(t, b)
	invoke(t, dir, "enqueue", first, false)
	b.Sequence++
	second := queueBytes(t, b)
	invoke(t, dir, "enqueue", second, false)
	before := queueRead(t, filepath.Join(dir, queueData))
	addr := netip.MustParseAddrPort("127.0.0.1:9443")
	receipt := string(queueBytes(t, r))
	secret := errors.New("不可回显的响应内容")
	for _, tc := range []struct {
		name string // 本次独立的测试场景。
		code int    // 响应状态，零表示未取得响应。
		body string // 只使用合成回执或故障内容。
		fail error  // 模拟请求或回执读取中断。
	}{
		{"超时", 0, "", context.DeadlineExceeded},
		{"传输中断", 0, "", secret},
		{"回执中断", 200, "", secret},
		{"身份错误", 403, secret.Error(), nil},
		{"跳转", 307, receipt, nil},
		{"未确认", 202, receipt, nil},
		{"中心不可用", 503, receipt, nil},
		{"媒体类型错误", 200, receipt, nil},
		{"回执截断", 200, receipt[:len(receipt)-1], nil},
		{"超长回执", 200, receipt + strings.Repeat(" ", receiptLimit+1-len(receipt)), nil},
		{"多份回执", 200, receipt + receipt, nil},
		{"重复键", 200, `{"events":5,` + receipt[1:], nil},
		{"未知键", 200, `{"note":0,` + receipt[1:], nil},
		{"缺零计数", 200, strings.Replace(receipt, `,"duplicates":0`, "", 1), nil},
		{"计数不符", 200, strings.Replace(receipt, `"accepted":20`, `"accepted":19`, 1), nil},
		{"身份不符", 200, strings.Replace(receipt, r.CollectorID, "other", 1), nil},
		{"摘要不符", 200, strings.Replace(receipt, r.BatchSHA256, strings.Repeat("0", 64), 1), nil},
		{"完整确认", 200, receipt + strings.Repeat(" ", receiptLimit-len(receipt)), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			reply := localResponse(func(req *http.Request) (*http.Response, error) {
				calls++
				// 等待期间必须能独立读取同一队列。只允许首批正文，不携带计划、证书和人员会话。
				data, err := io.ReadAll(req.Body)
				deadline, timed := req.Context().Deadline()
				if err != nil || !timed || time.Until(deadline) > 12*time.Second || req.Method != "POST" ||
					req.URL.String() != "https://127.0.0.1:9443/integration/v1/regional" ||
					len(req.Header) != 1 || req.Header.Get("Content-Type") != "application/json" ||
					!bytes.Equal(data, first) || !bytes.Equal(invoke(t, dir, "next", nil, false), first) {
					t.Fatal("请求超出已批准的单批交接范围")
				}
				if tc.code == 0 {
					return nil, tc.fail
				}
				var reader io.Reader = strings.NewReader(tc.body)
				if tc.fail != nil {
					reader = iotest.ErrReader(tc.fail)
				}
				header := http.Header{"Content-Type": {"application/json"}}
				if tc.name == "媒体类型错误" {
					header.Set("Content-Type", "text/plain")
				}
				if tc.code == 307 {
					header.Set("Location", "https://127.0.0.1:9443/other")
				}
				return &http.Response{StatusCode: tc.code, Header: header, Body: io.NopCloser(reader)}, nil
			})
			var out bytes.Buffer
			err := deliverHead(addr, reply.send, plan, dir, "", &out)
			if calls != 1 {
				t.Fatal("单次交接未严格限定一次请求")
			}
			if tc.name == "完整确认" {
				if err != nil || !bytes.Equal(out.Bytes(), invoke(t, dir, "status", nil, false)) ||
					!bytes.Equal(invoke(t, dir, "next", nil, false), second) {
					t.Fatalf("单批确认位置错误，%v", err)
				}
				return
			}
			if err == nil || out.Len() != 0 || strings.Contains(err.Error(), secret.Error()) ||
				(tc.fail != nil && !errors.Is(err, tc.fail)) || !bytes.Equal(before, queueRead(t, filepath.Join(dir, queueData))) {
				t.Fatal("失败后遗漏错误、泄露内容或改变了队列")
			}
		})
	}
}

// TestDeliveryConcurrentAck 等待期间另一进程先确认了原批。即使中心给出匹配下一批的回执，也不得跳过下一批交接。
func TestDeliveryConcurrentAck(t *testing.T) {
	dir, b, first := sampleQueue(t, "65536")
	var plan regional.Config
	if err := readPlan(samplePlan, &plan); err != nil {
		t.Fatal(err)
	}
	invoke(t, dir, "enqueue", queueBytes(t, b), false)
	b.Sequence++
	second := queueBytes(t, b)
	invoke(t, dir, "enqueue", second, false)
	next := first
	next.Sequence = b.Sequence
	var err error
	next.BatchSHA256, err = fingerprint(b)
	if err != nil {
		t.Fatal(err)
	}
	reply := localResponse(func(*http.Request) (*http.Response, error) {
		invoke(t, dir, "ack", queueBytes(t, first), false)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(bytes.NewReader(queueBytes(t, next)))}, nil
	})
	var out bytes.Buffer
	err = deliverHead(netip.MustParseAddrPort("[::1]:9443"), reply.send, plan, dir, "", &out)
	if err == nil || out.Len() != 0 || !bytes.Equal(invoke(t, dir, "next", nil, false), second) {
		t.Fatal("迟到回执释放了未交付的下一批")
	}
}

// TestDeliveryPermit 只取本次交接的许可期限。等待中心回执时撤权又恢复，即使回执完全正确也不能确认旧批次。
func TestDeliveryPermit(t *testing.T) {
	s, dir := pollFixture(t, 1, func(req *http.Request) (*http.Response, error) {
		if req.URL.EscapedPath() == modelPath+"ietf-interfaces" {
			return sampleResponse(200, modelJSON("ietf-interfaces", "2018-02-20")), nil
		}
		return sampleResponse(200, `{"ietf-interfaces:interface":[{"name":"GE0/1","if-index":7,"oper-status":"up"}]}`), nil
	})
	// 合成任务只需一份范围稳定的测试许可，连接材料由真实握手联验单独核对。
	permit := filepath.Join(t.TempDir(), "device.json")
	s.permit.Enabled = true
	s.permit.ValidUntil = time.Now().UTC().Add(8 * time.Second)
	item := s.plan.Items[0]
	s.permit.Devices = []approvedDevice{{DeviceID: item.DeviceID, DeviceEpoch: item.DeviceEpoch,
		Ports: []approvedPort{{PortID: item.PortID, PortEpoch: item.PortEpoch, Name: "GE0/1", Index: 7, Items: []string{item.ID}}}}}
	data := queueBytes(t, s.permit)
	if err := os.WriteFile(permit, data, 0600); err != nil {
		t.Fatal(err)
	}
	_, _, scope, err := loadPermit(permit, s.permit.PlanSHA256)
	if err != nil {
		t.Fatal(err)
	}
	s.scope = scope
	if err := s.run(context.Background(), dir, false, io.Discard); err != nil {
		t.Fatal(err)
	}
	before := queueRead(t, filepath.Join(dir, queueData))
	reply := func(req *http.Request, allowed func() bool) (*http.Response, error) {
		defer req.Body.Close()
		got, ok := req.Context().Deadline()
		if !ok || !got.Equal(s.permit.ValidUntil) || !allowed() {
			t.Fatal("未绑定本次许可范围和截止时刻")
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(permit+".new", data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(permit+".new", permit); err != nil {
			t.Fatal(err)
		}
		if allowed() {
			t.Fatal("许可替换后恢复了原请求的权限")
		}
		receipt := regional.Receipt{EnterpriseID: s.plan.EnterpriseID, CollectorID: s.plan.CollectorID, Domain: s.plan.Domain,
			Cycle: s.plan.Cycle, Lease: s.plan.ExpectedRevision + 1, Sequence: 1, Accepted: 1, BatchSHA256: fmt.Sprintf("%x", sha256.Sum256(body))}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(bytes.NewReader(queueBytes(t, receipt)))}, nil
	}
	err = deliverHead(netip.MustParseAddrPort("127.0.0.1:443"), reply, s.plan, dir, permit, io.Discard)
	if !errors.Is(err, errPermitChanged) || !bytes.Equal(before, queueRead(t, filepath.Join(dir, queueData))) {
		t.Fatalf("撤权后仍确认了在途请求，错误 %v", err)
	}
}
