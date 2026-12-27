"""在本机验收时核对 OpenAPI 3.1 的 JSON 示例和实际往返数据。只在显式选择时加载。"""

from collections import Counter
import json
from pathlib import Path
from threading import Lock

from openapi_schema_validator import OAS31Validator, oas31_format_checker
from referencing import Registry


class Contract:
    """每轮验收只读一份接口文档。并发重投共用计数，校验结束后不保留请求和响应。"""

    def __init__(self, filename="openapi.json"):
        """检查公开接口的数据定义和所有内嵌示例。定义错误时在创建测试库前停止。"""
        spec = json.loads((Path(__file__).resolve().parents[1] / "docs" / filename).read_bytes())
        if spec["openapi"] != "3.1.0":
            raise ValueError("当前验收只支持 OpenAPI 3.1.0")
        self.components = spec["components"]  # 只允许引用本文件中的数据定义。
        self.paths = spec["paths"]  # 按对外路径和请求方法查找契约。
        self.lock = Lock()  # 并发请求只在累计结果时加锁。
        self.seen = Counter()  # 路径、方法、状态码对应的已验证响应数。
        self.examples = 0  # 实际通过校验的内嵌示例数。
        for schema in self.components["schemas"].values():
            OAS31Validator.check_schema(schema)
        for path, methods in self.paths.items():
            for method, operation in methods.items():
                for block in [operation.get("requestBody", {}), *operation["responses"].values()]:
                    content = block.get("content", {}).get("application/json", {})
                    if "example" in content:
                        self.validate(block, content["example"], f"{method} {path} 示例")
                        self.examples += 1

    def validate(self, block, value, label):
        """用当前文档解析本地引用。失败只报告规则和字段位置，不把业务值或正文写到日志。"""
        model = block["content"]["application/json"]["schema"]
        # 空注册表不提供远程下载。各请求独立解析，避免并发校验共享引用位置。
        validator = OAS31Validator({"components": self.components, "allOf": [model]},
                                   format_checker=oas31_format_checker, registry=Registry())
        issue = next(validator.iter_errors(value), None)
        if issue:
            raise ValueError(f"{label} 的 {issue.json_path} 不符合 {issue.validator} 约束")

    def check(self, path, method, request, status, response):
        """只比对公开协议中的调用。拒绝测试可故意使用不合规输入，此时仍核对错误响应。"""
        path = path.split("?")[0]
        if path.startswith(("/integration/v1/receipts/", "/integration/v2/receipts/")):
            path = path.rsplit("/", 1)[0] + "/{receipt}"
        if path not in self.paths:
            return
        method = method.lower()
        operation = self.paths[path][method]
        if status < 300 and "requestBody" in operation:
            self.validate(operation["requestBody"], json.loads(request), f"{method} {path} 请求")
        self.validate(operation["responses"][str(status)], response, f"{method} {path} 响应 {status}")
        with self.lock:
            self.seen[path, method, status] += 1

    def finish(self):
        """全部请求结束后逐项确认每种公开操作都取得了成功响应，不能用拒绝结果代替。"""
        missing = {(path, method) for path, methods in self.paths.items() for method in methods}
        missing.difference_update((path, method) for path, method, status in self.seen if status < 300)
        if missing:
            raise RuntimeError(f"缺少成功调用的接口 {sorted(missing)}")
        print(f"通过 OpenAPI 校验，共 {len(self.paths)} 个接口、{self.examples} 个示例、"
              f"{sum(self.seen.values())} 份实际响应，状态码 {sorted({key[2] for key in self.seen})}")
