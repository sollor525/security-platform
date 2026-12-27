# 统一安全运营平台

面向企业安全、网络和业务运维团队。平台把已授权的网络设备、主机和安全产品放在同一张有时间和来源的关系图上。发生故障或安全告警时，使用者可以核实影响范围、分派处置、跟踪各产品的实际结果。

**本机开发版已能独立运行。** 按[开发说明](docs/DEVELOPMENT.md)准备 PostgreSQL、创建本地账号并导入合成台账和运营资料，即可查看资产、八层拓扑、业务影响、事件、风险及工单。也可以分别启用产品样例接入、区域采样、固定报告和离线助手。管理和机器入口只监听回环地址。

企业手册描述设计目标。当前机器接入用本地证书和合成资料验证，通知、协同审批和模型使用离线替身，没有生产控制通道。现场产品、设备型号、企业身份和承载能力需另行验收。按[任务进度](docs/TASKS.md)定位功能，按[本机验收记录](docs/VALIDATION.md)核对证据和限制。

| 读者要做的事 | 阅读入口 |
| --- | --- |
| 取得可在 Linux 上独立试用的程序 | [生成、校验和运行离线试用包](docs/OFFLINE.md) |
| 在本机建档与排查故障 | [账号、采样和保留](docs/LOCAL_ADMIN.md) · [台账、拓扑与助手](docs/LOCAL_ANALYSIS.md) · [隔离恢复和回退](docs/RECOVERY.md) |
| 核对业务结果 | [产品、事件与工单](docs/LOCAL_CONNECTORS.md) · [报告与分享](docs/LOCAL_REPORTS.md) · [离线审批演练](docs/REHEARSAL.md) |
| 判断平台是否适合企业 | [产品白皮书](docs/handbook/PRODUCT.md) · [唯一的项目与产品需求规格](docs/handbook/REQUIREMENTS.md) |
| 决定部署哪些产品、由谁负责 | [解决方案总体设计](docs/handbook/SOLUTION.md) · [产品接入能力矩阵](docs/handbook/CAPABILITIES.md) |
| 跟随案例配置一个站点并查看结果 | [用户手册](docs/handbook/OPERATIONS.md) · [配置参考](docs/handbook/SETTINGS.md) · [联合部署与维护](docs/handbook/DEPLOYMENT.md) |
| 了解数据流、权限和故障影响 | [概要设计及模块索引](docs/handbook/ARCHITECTURE.md) · [详细设计](docs/handbook/DETAILED_DESIGN.md) |
| 接入设备或其他安全产品 | [网管协议与采集模块](docs/handbook/modules/NETWORK.md) · [产品接入规范](docs/handbook/API.md) |
| 验证是否达到要求 | [测试验收方案](docs/handbook/ACCEPTANCE.md) · [开发任务与依赖](docs/TASKS.md) |

本仓库维护统一平台和整体解决方案。主机产品 [NSM](https://github.com/sollor525/NSM) 维护自己的 Agent、管理平台、主机协议和执行边界。各产品独立构建、发布和验证，集成依靠版本化接口。两套产品资料分开归档，任务状态只在所属仓库维护。
