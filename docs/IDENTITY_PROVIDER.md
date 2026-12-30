# 企业身份服务配置

平台默认关闭外部登录。管理员可为一个企业登记一个 OpenID Connect 单点登录服务和一个通过 TLS 加密连接的 LDAP 目录。先在[访问清单](../examples/access.json)中核准人员、稳定主体号和权限，再配置服务。姓名、邮箱和目录组都不能代替稳定主体号，登录成功不会自动建号或授予角色。

## 准备私有文件

下例的地址和编号均为合成资料。按需保留 `oidc`、`ldaps` 中的一项或两项。`origin` 是浏览器访问平台的固定入口，须使用 `http://127.0.0.1:端口`，不能填自动分配的端口、外部主机或反向代理地址。

```json
{
    "enterprise_id": "11111111-1111-4111-8111-111111111111",
    "origin": "http://127.0.0.1:8181",
    "oidc": {
        "issuer": "https://login.example.test/tenant",
        "client_id": "local-console",
        "authorization_endpoint": "https://login.example.test/tenant/auth",
        "token_endpoint": "https://login.example.test/tenant/token",
        "jwks_uri": "https://login.example.test/tenant/keys",
        "ca_file": "login-ca.pem",
        "mfa_acr": "urn:example:mfa"
    },
    "ldaps": {
        "issuer": "ldaps://directory.example.test:636",
        "ca_file": "directory-ca.pem",
        "attribute": "entryUUID",
        "users": {
            "directory-user": "uid=directory-user,ou=people,dc=example,dc=test"
        }
    }
}
```

配置文件由平台进程账号持有，权限设为 `0600`。`ca_file` 指向专用签发机构的 PEM 证书文件，可以相对配置文件定位，须由平台账号或系统管理员持有，禁止组和其他账号写入。每个文件最多 128 KiB，拒绝符号链接，配置文件也不允许硬链接。把文件放在受保护目录内，不要把口令、私钥或令牌写入配置或提交到仓库。

在访问清单的 `users` 中，为每位外部人员设置登录方式 `auth_method`、服务标识 `issuer` 和稳定主体号 `external_subject`。登录方式填 `oidc` 或 `ldaps`，服务标识要与上面对应的 `issuer` 完全一致。目录用户的本地 `id` 必须在 `ldaps.users` 里有对应条目。不要给外部登录账号设置本地口令。

## 绑定账号并启动

保留一位有权限读取恢复状态的本地管理员。实际登录入口和 `origin` 必须相同。以下示例把已核实的本地账号改为单点登录，其他字段和人员仍按完整清单提交。首次绑定前应确认签发方确实能提供所需的多因素认证。

```json
{
    "id": "approver",
    "name": "审批员",
    "role": "security_admin",
    "state": "active",
    "domains": ["east-prod"],
    "permissions": ["incidents.read", "cases.review"],
    "auth_method": "oidc",
    "issuer": "https://login.example.test/tenant",
    "external_subject": "employee-1041"
}
```

审核完整访问清单并填写当前 `expected_revision`。其余本地账号无新增、重新启用或改密时，可运行以下命令。`SP_DATABASE_URL` 指向已经迁移的专库。

```sh
printf '{}\n' | build/platform configure /path/to/access.json
build/platform serve -listen 127.0.0.1:8181 -identity /path/to/identity.json
```

本地转外部会清除旧口令摘要，原会话失效。已绑定账号不能换主体、换签发方或退回本地登录。替换人员时先关闭旧账号，另建主体。系统管理页只显示登录方式，不返回完整的外部绑定。

企业一旦登记过外部账号，即使后来停用，审批、工单办理、报告和分析导出以及布局分享仍需当次单点登录提供认可的多因素等级。账号本身还须持有所需权限。目录、本地和单因素单点登录不能获得这些操作。只有本地账号的试用企业沿用原有权限，不能作为多因素验收依据。

## 单点登录

1. 在签发方登记 `client_id` 对应的公共客户端，允许授权码流程和 [PKCE 的 S256 校验](https://www.rfc-editor.org/rfc/rfc7636.html)。本例回调为 `http://127.0.0.1:8181/api/v1/identity/callback`。浏览器也要信任登录站点证书。
2. `issuer` 与签发方标识逐字一致。浏览器授权地址 `authorization_endpoint`、换取令牌地址 `token_endpoint`、签名公钥集地址 `jwks_uri` 必须为三个不同的同站 HTTPS 地址。后端不自动发现服务，不走环境代理，不跟随跳转。
3. 用身份令牌中的 `sub` 登记主体号，保留大小写，限 1～255 个可打印 ASCII 字符，不能全为空格。平台对照[身份令牌核验规则](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation)检查签名、签发方、客户端和本次登录的随机数。此版本接受 RS256、ES256 签名，只允许本客户端作为唯一受众。
4. 平台要求认证时间 `auth_time` 和签发时间 `iat` 都在最近 5 分钟内，认证不得晚于签发，令牌有效期不超过 1 小时。`mfa_acr` 只能填写由企业核实确实需要多因素认证的等级，不能设置为[低保障等级 `0`](https://openid.net/specs/openid-connect-core-1_0.html#IDToken)。令牌中的 `acr` 与该值完全一致才标记为多因素认证，未填或不一致均按单因素处理。

授权往返限两分钟，服务端只接受一次回调。回调含 `code` 和 `state`，分别是授权码和本次随机状态。可选的 `iss` 必须等于登记的签发方。`session_state` 是签发方附带的状态，只接受一个非空、最多 1024 字节的值，不保存或用它授权。其他或重复字段会使本次登录失败。

## 企业目录

`issuer` 必须是带明确端口的 `ldaps://主机:端口`。在 `users` 中把本地主体号对应到完整目录名称，最多 1024 人。目录只需允许读取本人账号的稳定编号。普通目录使用 [entryUUID](https://www.rfc-editor.org/rfc/rfc4530.html)，Active Directory 可改用二进制 [objectGUID](https://learn.microsoft.com/en-us/windows/win32/adschema/a-objectguid)。访问清单统一登记小写、带连字符的非零 UUID，例如 `12345678-1234-4abc-8102-ded68f323901`。

平台先核对目录证书，再用本人输入的目录口令绑定一次，仅读取该对象的指定属性。目录拒绝、转交其他服务器、身份不唯一或返回编号与登记不符时登录失败。更名时先核实稳定编号仍属于原人员，再调整完整目录名称。此登录方式不提供多因素认证依据。

## 变更与验证

离职或撤权应同时在平台访问清单中停用账号并提交新修订，使旧会话和未完成的登录失效。平台不轮询目录状态，也不接收签发方的退出通知。仅停用上游账号可能留下未过期的平台会话。平台退出只结束本地会话。隔离恢复期间不启动外部认证，应使用已复核的本地管理员。

平台启动时核对文件，实际登录时才联系外部服务。两种后端连接均要求 TLS 1.2 或更高版本，每次登录的远端核验限时 8 秒。单份 HTTPS 响应或一次目录登录的累计回复上限为 128 KiB。更换信任根、调整映射或关闭服务后重启控制台。配置原文及实际加载的证书文件共同决定外部会话的身份配置摘要，任何字节变化都会改变摘要。签名公钥由协议库在服务进程内缓存，需要立即弃用旧公钥时应同步重启并撤销受影响的会话。

在本机隔离回环环境执行 `go test -race -count=1 ./internal/identity/...`，核对真实 HTTPS 授权码交换、目录本人绑定、两种编号格式、过期拒绝和换证。测试使用临时证书和合成身份。上线前另用获准的测试账号核对企业签发方、认证等级、目录读权限、停用与撤权后的会话行为。
