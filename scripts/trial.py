"""在构建机的独立临时目录内运行已核对的本机试用包，退出时清理副本，不更新试用包。"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile

import package


def check_trial(archive, contract=False, analysis=False):
    """只运行与当前构建一致的包，可按包内文档核对实际接口。任一校验失败即停止并清理试用目录。"""
    data = package.read(archive, package.MAX_ARCHIVE)
    package.require(data == package.encode(package.collect()), "试用包与本机构建不一致，请核实版本")
    package.verify(data)
    with tempfile.TemporaryDirectory(prefix="sp-trial-", dir="/tmp") as directory:
        root = Path(directory)
        # 只解包已核对的内存内容。标准输入不可回退，须明确指定 gzip 压缩格式。
        subprocess.run(["tar", "--extract", "--gzip", "--no-same-owner", "--keep-old-files", "--file=-"],
                       cwd=root, input=data, check=True, timeout=60)
        subprocess.run(["sha256sum", "--strict", "--check", "--quiet", "SHA256SUMS"], cwd=root, check=True, timeout=60)
        checked = subprocess.check_output(["build/collector", "check", "examples/regional/plan.json"],
                                          cwd=root, input=(root / "examples/regional/batch.json").read_bytes(), timeout=15)
        package.require(json.loads(checked) == {"checked": 20, "offline": True}, "离线采集样例结果不符")
        result = json.loads(subprocess.check_output(["build/rehearsal"], cwd=root,
                                                    input=(root / "examples/rehearsal.json").read_bytes(), timeout=15))
        package.require(result["read_only"] and result["simulated_requests"] == 0, "协同演练未保持只读")

        # 转换器只读取包内的合成输入，标准输出须有三份分侧摘要，不含产品凭据。
        sample = "examples/analysis/ndr-ng/"
        converted = subprocess.check_output(["build/analysis-adapter", "-config", sample + "config.json", "-kind", "transactions"],
                                            cwd=root, input=(root / sample / "transactions.json").read_bytes(), timeout=15)
        package.require(len(json.loads(converted)["events"]) == 3, "离线事务转换结果不符")

        # 只带入验收脚本，程序、页面、接口说明及业务资料都必须来自同一个试用包。
        (root / "scripts").mkdir()
        scripts = ["smoke.py", "acceptance.py"]
        if contract:
            scripts.append("contract.py")
        if analysis:
            scripts.extend(["analysis_check.py", "analysis_instance.py", "analysis_sync_check.py", "analysis_listeners.py"])
        for name in scripts:
            shutil.copyfile(package.ROOT / "scripts" / name, root / "scripts" / name)
        option = "--contract" if contract else "--business"
        command = [sys.executable, "-B", "scripts/smoke.py", option]
        # 发行包只用合成来源验收，外部产品的隔离联验在源码工作树中单独执行。
        env = {k: v for k, v in os.environ.items() if k not in ("SP_TEST_NDR_BIN", "SP_TEST_NTA_BIN", "SP_TEST_NSM_BIN")}
        if analysis:
            command.append("--analysis")
            # 数据库测试程序由准备机提供，不能从试用包内部取可执行服务器文件。
            source = env.get("SP_TEST_CLICKHOUSE_BIN", package.ROOT / "build/clickhouse/clickhouse")
            env["SP_TEST_CLICKHOUSE_BIN"] = str(Path(source).resolve(strict=True))
        subprocess.run(command, cwd=root, check=True, env=env)
    print(f"试用包独立运行通过，SHA-256 为 {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", default=package.DEFAULT, help="相对于本仓库的试用包路径")
    parser.add_argument("--contract", action="store_true", help="按包内 OpenAPI 文档核对公开接口")
    parser.add_argument("--analysis", action="store_true", help="用另行准备的本机 ClickHouse 校验包内分析功能")
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    options = parser.parse_args()
    check_trial(package.ROOT / options.archive, options.contract, options.analysis)
