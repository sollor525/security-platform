# OpenID Connect 单点登录联验

用独立的 [oidc-provider](https://github.com/panva/node-oidc-provider) 签发服务、正式平台、临时 PostgreSQL 16 和 Chromium 核对[企业单点登录](IDENTITY_PROVIDER.md)。只使用隔离回环、合成账号和临时证书，不连接企业身份服务或已有数据库。

## 准备签发程序

按[本地开发与验证](DEVELOPMENT.md)准备平台、离线页面、PostgreSQL 工具、Playwright 1.60.0 和配套 Chromium。联验另需 Linux 的 `ip`、`unshare`、OpenSSL，以及创建网络和进程命名空间的权限。本机使用 Node.js 24.18.0、npm 11.16.0 和 oidc-provider 9.16.4。

仅在准备机上从仓库根目录执行以下命令。[验收锁文件](../scripts/oidc/package-lock.json)固定版本和包的完整性校验值，禁用依赖安装脚本。已有匹配的 `build/oidc` 时直接复用。离线主机预先带入该目录，包括 `node_modules/.package-lock.json`。正式运行和普通测试均不加载这些依赖。

```bash
(
    set -eu
    umask 077
    mkdir -p build/oidc
    cp scripts/oidc/package.json scripts/oidc/package-lock.json build/oidc/
    npm ci --prefix build/oidc --registry=https://registry.npmjs.org/ --strict-ssl=true \
        --ignore-scripts --no-bin-links --no-fund --no-audit
)
```

## 执行和判断

`PG_BINDIR` 和 `NODE_PATH` 分别指向本机 PostgreSQL 工具和包含 Playwright 的模块目录。按实际路径调整，下例只运行单点登录及基础的服务检查。测试过程不会联网安装依赖。

```bash
(
    export PG_BINDIR=/tmp/security-platform-pg16/local/bin
    export NODE_PATH="$PWD/build/browser/node_modules"
    unshare --net --mount --pid --fork --kill-child --mount-proc -- \
        bash -ec 'ip link set lo up; exec python3 -B scripts/smoke.py --site oidc'
)
```

签发服务只接收本次平台回调地址。PKCE 是授权码校验机制，平台提交用 SHA-256 生成的挑战值，签发服务在后端换取令牌时核对原始校验串。浏览器在两个独立窗口中分别完成合成用户的登录和授权。两次均请求多因素等级，签发服务按实际核对的合成输入给出 `acr`，即本次认证等级。

- 只提交合成口令，资产可读，页面收起导出按钮，导出接口返回 403。
- 另提交临时一次性码，页面显示多因素已核验，导出接口返回 200 和非空内容。
- 每次主动退出后，登录状态接口返回 401，恢复入口返回空值。专库须各有一次单因素和多因素登录成功记录、两次退出记录，且无剩余会话。

签发程序会提示使用临时内存存储。它只在本轮测试中保留状态，不能作为生产配置。程序在结束时关闭服务和浏览器，回收临时库、证书和密钥。模拟第二因素用于核对认证等级与平台权限的关系。企业实际的多因素设备、人员审批、签发方会话退出及现场接入仍须单独验收。
