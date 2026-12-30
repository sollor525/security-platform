package identitytest

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// startDirectory 在独立回环端口只处理一次绑定和一次本对象查询。测试结束先停监听，再回收所有连接。
func (s *Server) startDirectory(t testing.TB, cert tls.Certificate) string {
	t.Helper()
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	workers.Go(func() {
		for {
			conn, err := listener.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				t.Error("目录测试监听异常")
				return
			}
			workers.Go(func() {
				defer func() {
					if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
						t.Error("未能关闭测试目录连接")
					}
				}()
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Error("无法设置目录测试时限")
					return
				}
				s.serveDirectory(conn)
			})
		}
	})
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Error("无法关闭目录测试监听")
		}
		workers.Wait()
	})
	return "ldaps://" + listener.Addr().String()
}

// octets 按目录协议的字节串类型返回测试值，兼容文本属性和 AD 的二进制编号。
func octets(value string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "")
}

// reply 沿用请求的消息号，只构造绑定和本对象查询需要的三种回复。
func reply(conn net.Conn, id *ber.Packet, tag ber.Tag, body ...*ber.Packet) bool {
	envelope := ber.NewSequence("")
	envelope.AppendChild(id)
	result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	for _, part := range body {
		result.AppendChild(part)
	}
	envelope.AppendChild(result)
	raw := envelope.Bytes()
	n, err := conn.Write(raw)
	return err == nil && n == len(raw)
}

// outcome 返回测试目录的固定结果，不将口令或目录记录放进诊断文本。
func outcome(conn net.Conn, id *ber.Packet, tag ber.Tag, code int) bool {
	return reply(conn, id, tag, ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""), octets(""), octets(""))
}

// serveDirectory 核对实际发送的目录版本、完整名称、基本范围、查询上限和属性列表。格式不符时立即结束本次测试连接。
func (s *Server) serveDirectory(conn net.Conn) {
	reader := io.LimitReader(conn, 32<<10)
	bind, err := ber.ReadPacket(reader)
	if err != nil || len(bind.Children) != 2 || bind.Children[1].Tag != ldap.ApplicationBindRequest {
		return
	}
	s.mu.Lock()
	s.binds++
	s.mu.Unlock()
	fields := bind.Children[1].Children
	if len(fields) != 3 || fields[0].Value != int64(3) || fields[1].Value != directoryDN ||
		fields[2].Tag != 0 || fields[2].Data.String() != DirectoryPassword {
		outcome(conn, bind.Children[0], ldap.ApplicationBindResponse, ldap.LDAPResultInvalidCredentials)
		return
	}
	if !outcome(conn, bind.Children[0], ldap.ApplicationBindResponse, ldap.LDAPResultSuccess) {
		return
	}
	query, err := ber.ReadPacket(reader)
	if err != nil || len(query.Children) != 2 || query.Children[1].Tag != ldap.ApplicationSearchRequest {
		return
	}
	fields = query.Children[1].Children
	if len(fields) != 8 || fields[0].Value != directoryDN || fields[1].Value != int64(ldap.ScopeBaseObject) ||
		fields[2].Value != int64(ldap.NeverDerefAliases) || fields[3].Value != int64(1) ||
		fields[4].Value != int64(5) || fields[5].Value != false || fields[6].Tag != ldap.FilterPresent ||
		fields[6].Data.String() != "objectClass" || len(fields[7].Children) != 1 {
		return
	}
	name := fields[7].Children[0].Data.String()
	value := DirectorySubject
	switch name {
	case "entryUUID":
	case "objectGUID":
		// 与 entryUUID 对应的 AD 字节顺序，独立列出测试样本，避免与待测转换共享实现。
		value = string([]byte{0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0xbc, 0x4a, 0x81, 0x02, 0xde, 0xd6, 0x8f, 0x32, 0x39, 0x01})
	default:
		return
	}
	values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
	values.AppendChild(octets(value))
	attr := ber.NewSequence("")
	attr.AppendChild(octets(name))
	attr.AppendChild(values)
	attrs := ber.NewSequence("")
	attrs.AppendChild(attr)
	if reply(conn, query.Children[0], ldap.ApplicationSearchResultEntry, octets(directoryDN), attrs) {
		outcome(conn, query.Children[0], ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess)
	}
}
