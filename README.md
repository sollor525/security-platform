# 统一安全运营平台

面向企业安全、网络和业务运维团队。平台把已授权的网络设备、主机和安全产品放在同一张有时间和来源的关系图上。发生故障或安全告警时，使用者可以核实影响范围、分派处置、跟踪各产品的实际结果。

**本机开发版已能独立运行。** 按[开发说明](docs/DEVELOPMENT.md)准备 PostgreSQL、创建本地账号并导入合成台账和运营资料，即可查看资产、八层拓扑、业务影响、事件、风险及工单。也可以分别启用产品样例接入、区域采样、固定报告和离线助手。管理和机器入口只监听回环地址。

**可用 ClickHouse 查事务、告警和成案依据。** 备好[开发依赖](docs/DEVELOPMENT.md)后运行 `python3 -B scripts/smoke.py --analysis-preview`。在[订单样例](docs/ANALYSIS.md)中，两个合成观察点的四笔事务对应三次调用。补交迟到响应后，再从 NDR-NG 告警核对同一服务的 NSM 请求检测和当时监听。

[本机业务联验](docs/SITE_VALIDATION.md)把普通首页访问送到 NSM，并由订单网关和服务分别交付事务。两端有同一次请求的可信编号时，平台核对两份原件后只计一次调用。NSM 可以持续交付已批准的请求检测，监听另行授权。[联合调查](docs/ANALYSIS_SYNC.md#真实告警联合调查)已用 NDR-NG 旁路事务和签名告警、NSM 主机检测核对同一事件。NTA 提供告警线索。当前 NSM 与 NDR-NG 的原生摘要没有共同的尝试号，同一服务成案仍不能证明是同一笔请求。

本机可接入企业身份、只读设备接口和工单通知。协同审批及模型仍使用离线替身。企业手册描述设计目标，具体实现、隔离验收与现场条件见[任务进度](docs/TASKS.md)、[基础验收](docs/VALIDATION.md)及[分析验收](docs/ANALYSIS_VALIDATION.md)。

| 读者要做的事 | 阅读入口 |
| --- | --- |
| 取得可在 Linux 上独立试用的程序 | [生成、校验和运行离线试用包](docs/OFFLINE.md) |
| 在本机建档与排查故障 | [账号、采样和保留](docs/LOCAL_ADMIN.md) · [台账、拓扑与助手](docs/LOCAL_ANALYSIS.md) · [隔离恢复和回退](docs/RECOVERY.md) |
| 核对业务结果 | [产品、事件与工单](docs/LOCAL_CONNECTORS.md) · [报告与分享](docs/LOCAL_REPORTS.md) · [离线审批演练](docs/REHEARSAL.md) |
| 核对慢请求、告警与来源进度 | [本机分析与运维](docs/ANALYSIS.md) · [分析接口](docs/analysis-openapi.json) · [NDR-NG 和 NTA 只读同步](docs/ANALYSIS_SYNC.md) |
| 从告警核对主机和服务 | [NSM 持续告警、单页交接与监听核对](docs/ANALYSIS_NSM.md) · [NDR-NG 目标授权](docs/ANALYSIS_SYNC.md#按签名核实目标) |
| 核实两端是否为同一笔请求 | [订单网关和服务接入](docs/REQUESTS.md) · [原生产品与真实业务的验收范围](docs/SITE_VALIDATION.md) |
| 配置企业接入 | [单点登录和目录](docs/IDENTITY_PROVIDER.md) · [设备只读采样](docs/DEVICE.md) · [工单通知](docs/WEBHOOK.md) |
| 验证换主和容量 | [同步热备、持续负载与分析库重建](docs/SITE_REHEARSAL.md) |
| 离线转换脱敏资料 | [NDR-NG 事务与告警](docs/ANALYSIS_ADAPTER.md) · [VPP-SEGW 网关告警](docs/ANALYSIS_SEGW.md) · [VPP-IPS 单次告警](docs/ANALYSIS_IPS.md) |
| 判断平台是否适合企业 | [产品白皮书](docs/handbook/PRODUCT.md) · [唯一的项目与产品需求规格](docs/handbook/REQUIREMENTS.md) |
| 决定部署哪些产品、由谁负责 | [解决方案总体设计](docs/handbook/SOLUTION.md) · [产品接入能力矩阵](docs/handbook/CAPABILITIES.md) |
| 跟随案例配置一个站点并查看结果 | [用户手册](docs/handbook/OPERATIONS.md) · [配置参考](docs/handbook/SETTINGS.md) · [联合部署与维护](docs/handbook/DEPLOYMENT.md) |
| 核对同一次请求、慢调用和告警数量 | [调查示例](docs/handbook/SOLUTION.md#从慢请求追到告警) · [事务关联和分析设计](docs/handbook/modules/ANALYTICS.md) · [验收对照组](docs/handbook/ACCEPTANCE.md#订单查询对照组) |
| 了解数据流、权限和故障影响 | [概要设计及模块索引](docs/handbook/ARCHITECTURE.md) · [详细设计](docs/handbook/DETAILED_DESIGN.md) |
| 接入设备或其他安全产品 | [网管协议与采集模块](docs/handbook/modules/NETWORK.md) · [产品接入规范](docs/handbook/API.md) |
| 验证是否达到要求 | [测试验收方案](docs/handbook/ACCEPTANCE.md) · [开发任务与依赖](docs/TASKS.md) |

本仓库维护统一平台和整体解决方案。主机产品 [NSM](https://github.com/sollor525/NSM) 维护自己的 Agent、管理平台、主机协议和执行边界。各产品独立构建、发布和验证，集成依靠版本化接口。两套产品资料分开归档，任务状态只在所属仓库维护。
