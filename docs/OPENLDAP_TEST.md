# OpenLDAP 目录登录联验

在隔离回环里，用真实的 OpenLDAP 服务端 `slapd`、临时 PostgreSQL 16、正式人员 HTTP 路由和[企业身份协议](IDENTITY_PROVIDER.md)验证登录。浏览器由带独立 Cookie 存储的 HTTP 客户端代替。只创建合成企业和目录用户，禁止复用在用账号、数据库或目录服务。

## 准备服务端程序

本机验收使用 Ubuntu 20.04 amd64 的 `slapd` 包 `2.4.49+dfsg-2ubuntu1.10`，与本机 `libldap-2.4-2` 版本一致。工具只在 `build/ldap` 复用，不安装系统服务。已备妥同版程序时跳过下载。以下命令适用于本机已有对应受信发行版软件包索引，且尚未创建 `build/ldap` 的环境。缺少匹配版本或依赖时先核对发行版，不要混用其他版本的库。

```bash
(
    set -eu
    umask 077
    mkdir -p build
    mkdir build/ldap
    cd build/ldap
    version=2.4.49+dfsg-2ubuntu1.10
    file="slapd_${version}_amd64.deb"
    sum=$(apt-cache show "slapd=$version" | awk '/^SHA256:/ {print $2; exit}')
    test "$sum" = 6f98da7b95d1def49205eaac5f9254f0445fee2f2e1145b52ea159ebf6ca2ecd
    trap 'rm -f -- "$file"' EXIT
    curl --fail --silent --show-error --proto '=https' --max-time 80 --connect-timeout 12 \
        --output "$file" "https://archive.ubuntu.com/ubuntu/pool/main/o/openldap/$file"
    printf '%s  %s\n' "$sum" "$file" | sha256sum --check -
    dpkg-deb --fsys-tarfile "$file" | tar --extract --no-same-owner --file=- --wildcards \
        './usr/lib/ldap/back_mdb*.so*' './usr/lib/x86_64-linux-gnu/libslapi-*.so*' \
        ./usr/sbin/slapacl ./usr/sbin/slapadd ./usr/sbin/slapcat ./usr/sbin/slapd \
        ./usr/sbin/slappasswd ./etc/ldap/schema/core.schema ./usr/share/doc/slapd/copyright
)
```

包内的 `slapd` 等工具是指向同一程序的硬链接，提取时须保留 `slapacl`。验收只向这些子进程设置动态库路径，使用 `/usr/bin/prlimit` 把每个进程的文件描述符上限设为 1024。保留的约 1.7 MiB 文件不含任何目录数据、证书或账号。

## 执行和判断

先按[本地开发与验证](DEVELOPMENT.md)准备 Go 依赖、平台程序、离线页面和 PostgreSQL 工具。进入仓库根目录，在允许创建临时进程和网络空间的本机执行。`PG_BINDIR` 指向已准备的 PostgreSQL 16 工具目录，示例沿用本机复用路径。

```bash
(
    export PG_BINDIR=/tmp/security-platform-pg16/local/bin
    export GOCACHE="$PWD/build/go-cache" GOTOOLCHAIN=local GOPROXY=off
    export SP_TEST_OPENLDAP=1
    unshare --net --mount --pid --fork --kill-child --mount-proc -- \
        bash -ec 'ip link set lo up; exec python3 -B scripts/smoke.py --test-storage --race'
)
```

`SP_TEST_OPENLDAP=1` 显式启用 `internal/console` 中的 `TestOpenLDAPConsole`。未启用时普通回归只验证协议替身。启用后若缺少程序、没有专属 `console_test` 临时库，或存在回环以外的网络接口，该项失败。不要把跳过计为通过。

1. `slapadd` 离线导入合成用户，`slapcat` 独立读取目录生成的 `entryUUID`，作为平台登记的稳定人员编号。临时证书、密钥和随机口令不传给其他系统。
2. 通过控制台登录，检查会话、刷新、允许读取的观察域和单因素认证下禁止导出的结果。退出后核对平台已删除服务端会话。
3. 停掉 `slapd` 后用原库在同一回环端口重启，确认可再次登录。停用平台账号，检查已登录会话立即失效。重新启用后旧会话仍无效。
4. 另建含同名、同口令用户的独立目录。先核对新编号能通过目录认证，再检查平台拒绝继承旧授权。两次拒绝均应留有审计，人员响应和审计中均不应出现目录编号、口令或令牌。

## 本机记录与清理

2026 年 12 月 29 日，使用上述软件版本和独立临时库单独执行 `go test -mod=readonly -race -count=1 -v -run '^TestOpenLDAPConsole$' ./internal/console`，上述四项通过。该命令依赖验收进程传入的专用连接，日常复验使用上方完整入口。停止目录进程后，测试框架回收临时数据库、配置和密钥。本轮下载包已清理，保留 `build/ldap` 供复测。

这次验证覆盖平台侧停用和目录人员换号。现场企业目录、真实人员离职同步、目录集群切换、正式证书轮换及 Active Directory 实机兼容均需另验。
