# 统一安全运营平台

面向企业安全、网络和业务运维团队。平台把已授权的网络设备、主机和安全产品放在同一张有时间和来源的关系图上。发生故障或安全告警时，使用者可以核实影响范围、分派处置、跟踪各产品的实际结果。

**当前开发版可在本机运行基础服务、检查 PostgreSQL 版本记录，并用合成采样计算端口速率。** 运行方法见[本地开发与验证](docs/DEVELOPMENT.md)。管理入口仅监听本机回环地址，不接入真实产品、设备或模型。

手册描述设计基线 1 的目标行为。首个业务目标是独立只读运行，复核一个已登记站点和一个产品来源的资产、拓扑及事件。已验证范围见[任务进度](docs/TASKS.md)。

| 读者要做的事 | 阅读入口 |
| --- | --- |
| 判断平台是否适合企业 | [产品白皮书](docs/handbook/PRODUCT.md) · [唯一的项目与产品需求规格](docs/handbook/REQUIREMENTS.md) |
| 决定部署哪些产品、由谁负责 | [解决方案总体设计](docs/handbook/SOLUTION.md) · [产品接入能力矩阵](docs/handbook/CAPABILITIES.md) |
| 跟随案例配置一个站点并查看结果 | [用户手册](docs/handbook/OPERATIONS.md) · [配置参考](docs/handbook/SETTINGS.md) · [联合部署与维护](docs/handbook/DEPLOYMENT.md) |
| 了解数据流、权限和故障影响 | [概要设计及模块索引](docs/handbook/ARCHITECTURE.md) · [详细设计](docs/handbook/DETAILED_DESIGN.md) |
| 接入设备或其他安全产品 | [网管协议与采集模块](docs/handbook/modules/NETWORK.md) · [产品接入规范](docs/handbook/API.md) |
| 验证是否达到要求 | [测试验收方案](docs/handbook/ACCEPTANCE.md) · [开发任务与依赖](docs/TASKS.md) |

本仓库维护统一平台和整体解决方案。主机产品 [NSM](https://github.com/sollor525/NSM) 维护自己的 Agent、管理平台、主机协议和执行边界。各产品独立构建、发布和验证，集成依靠版本化接口。两套产品资料分开归档，任务状态只在所属仓库维护。
