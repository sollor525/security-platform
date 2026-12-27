"""在构建机的独立临时目录内运行已核对的本机试用包，退出时清理副本，不更新试用包。"""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile

import package


def check_trial(archive, contract=False):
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

        # 只带入验收脚本，程序、页面、接口说明及业务资料都必须来自同一个试用包。
        (root / "scripts").mkdir()
        scripts = ["smoke.py", "acceptance.py"]
        if contract:
            scripts.append("contract.py")
        for name in scripts:
            shutil.copyfile(package.ROOT / "scripts" / name, root / "scripts" / name)
        option = "--contract" if contract else "--business"
        subprocess.run([sys.executable, "-B", "scripts/smoke.py", option], cwd=root, check=True)
    print(f"试用包独立运行通过，SHA-256 为 {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", default=package.DEFAULT, help="相对于本仓库的试用包路径")
    parser.add_argument("--contract", action="store_true", help="按包内 OpenAPI 文档核对公开接口")
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    options = parser.parse_args()
    check_trial(package.ROOT / options.archive, options.contract)
