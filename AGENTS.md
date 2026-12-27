# Repository Guidelines

## 仓库结构

本仓库维护统一安全运营平台的设计基线。先从 [README.md](README.md) 查找文档，再到 [开发任务清单](docs/TASKS.md) 核对任务编号、依赖和完成条件。

- [需求规格](docs/handbook/REQUIREMENTS.md) 是项目和产品需求的唯一正文。其他文档引用条款编号，避免重复维护。
- [概要设计](docs/handbook/ARCHITECTURE.md) 列出模块职责和对应的验收案例。模块设计放在 `docs/handbook/modules/`，产品间接口见 [API.md](docs/handbook/API.md)。
- 主机产品 NSM 在独立仓库维护。涉及 NSM 的改动，在这里记录接入约定和联合验收条件。

## 本地检查

当前仓库只有文档，尚无构建、启动或自动化测试入口。在仓库根目录运行以下命令。

- `git status --short` 查看新增和修改的文件。
- `git grep -n 'S08' -- docs` 查找引用拓扑验收案例的任务和设计文档。
- `git diff --check` 检查未暂存改动中的空白错误。暂存后运行 `git diff --cached --check`。

## 写作与命名

用中文写正文和手写代码注释，首次出现协议字段时解释用途。Markdown 每个自然段写在一行，使用相对链接。手册文件名用大写英文，多个单词以下划线分隔，如 `DETAILED_DESIGN.md`。手写代码每级缩进四个空格，独占一行的花括号与所属语句对齐。保留语言强制格式化工具和生成器的输出。

## 验收与示例

修改行为描述时，同步核对需求、模块设计和[验收方案](docs/handbook/ACCEPTANCE.md)。例如，审核任务 `SP-06` 的拓扑分层设计时，对照需求 8.1 和 [TOPOLOGY.md](docs/handbook/modules/TOPOLOGY.md)，检查案例 `S08` 是否覆盖全部八个图层。

示例只用合成或脱敏数据。未执行的案例标为“未执行”，文档检查不能代替运行验收。

## 提交与合并请求

新增或移动文档后，逐一打开受影响的相对链接。文档提交沿用首次提交的 `docs: 中文摘要` 格式，例如 `docs: 明确拓扑分层规则`。合并请求中说明改动原因，关联适用的任务和需求条款，列出检查结果及待验证事项。
