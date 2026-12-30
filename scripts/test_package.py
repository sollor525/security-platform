"""用临时小文件验证试用包边界，不调用构建、数据库或网络，也不改动仓库的构建目录。"""

import contextlib
import io
import json
import os
from pathlib import Path
import re
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import package
import trial


class GuideTest(unittest.TestCase):
    """用真实手册和固定交付清单核对离线阅读范围，不依赖已生成的压缩包。"""

    def test_links_in_archive(self):
        """包内文档的相对链接必须在包内可打开。仅在源码中提供的示例应直接说明源码路径。"""
        for name in sorted(package.INPUTS):
            if not name.endswith(".md"):
                continue
            guide = package.ROOT / name
            for href in re.findall(r"\]\(([^)]+)\)", guide.read_text()):
                path = href.partition("#")[0]
                if not path or "://" in path:
                    continue
                with self.subTest(guide=name, link=href):
                    target = (guide.parent / path).resolve().relative_to(package.ROOT)
                    self.assertIn(str(target), package.CONTENTS)


class PackageTest(unittest.TestCase):
    """每个用例独占一个自动回收的临时目录，构建信息和依赖均由小型替身提供。"""

    def setUp(self):
        """以原始合成样例和固定替身填充白名单，模拟已有构建和可读的依赖缓存。"""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.root = root  # 本例的源码、缓存和输出共用此目录。
        self.output = root / package.DEFAULT  # 本例唯一的默认试用包路径。
        for name in package.INPUTS:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if name in package.PROGRAMS:
                path.write_bytes(b"\x7fELF" + name.encode())
                path.chmod(0o755)
            elif name in package.EXAMPLES:
                path.write_bytes((package.ROOT / name).read_bytes())
            elif name == "docs/analysis-openapi.json":
                path.write_text('{"info":{"version":"2.0"}}')
            elif name == "docs/openapi.json":
                path.write_text('{"info":{"version":"1.0"}}')
            else:
                path.write_text(name)
        (root / "LICENSE").write_text("Go")
        (root / "go.sum").write_text("".join(f"{name} v1.2.3 h1:test\n" for name in sorted(package.GO)))
        for name in package.GO:
            folder = root / (name.replace("Azure", "!azure") + "@v1.2.3")
            folder.mkdir(parents=True)
            (folder / "LICENSE").write_text(name)
            if name == "github.com/coreos/go-oidc/v3":
                (folder / "NOTICE").write_text("CoreOS")
        lock = {"": {"dependencies": {"vue": "1.0.0", "@lucide/vue": "1.0.0"}}}
        for name in package.FRONTEND:
            folder = root / "web/node_modules" / name
            folder.mkdir(parents=True)
            entry = {"name": name, "version": "1.0.0"}
            (folder / "package.json").write_text(json.dumps(entry))
            (folder / ("LICENSE.md" if name == "vite" else "LICENSE")).write_text(name)
            lock["node_modules/" + name] = entry
        (root / "web/package-lock.json").write_text(json.dumps({"packages": lock}))
        patches = patch.multiple(package, ROOT=root, go=self.go)
        patches.start()
        self.addCleanup(patches.stop)

    def go(self, *args):
        """返回本例的本机环境或对应命令的构建信息，避免真正读取开发机工具链。"""
        if args[0] == "env":
            return json.dumps({"GOVERSION": "go1.25.0", "GOROOT": str(self.root), "GOMODCACHE": str(self.root)})
        path = args[-1]
        return (f"{path}: go1.25.0\n\tpath\tgithub.com/sollor525/security-platform/cmd/{Path(path).name}\n"
                "\tbuild\tGOOS=linux\n\tbuild\tGOARCH=amd64\n\tbuild\tCGO_ENABLED=0\n\tbuild\t-trimpath=true\n"
                + "".join(f"\tdep\t{name}\tv1.2.3\th1:test\n" for name in sorted(package.GO)))

    def test_reuse_and_verify(self):
        """重复打包和独立验证均保持原文件，排除非运行资料，保留真实的相对路径。"""
        (self.root / "build/measurement.json").write_text("local")
        (self.root / "examples/private.json").write_text("local")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            package.deliver(package.DEFAULT, False)
            state = self.output.stat()
            package.deliver(package.DEFAULT, False)
            (self.root / "build/platform").unlink()
            package.deliver(package.DEFAULT, True)
        self.assertEqual(len(set(output.getvalue().splitlines())), 1)
        self.assertEqual(state.st_ino, self.output.stat().st_ino)
        with tarfile.open(self.output) as archive:
            self.assertEqual(set(archive.getnames()), package.CONTENTS)
            self.assertEqual(archive.extractfile("licenses/@lucide/vue/LICENSE").read(), b"@lucide/vue")
            self.assertEqual(archive.extractfile("licenses/github.com/coreos/go-oidc/v3/NOTICE").read(), b"CoreOS")
            self.assertEqual(archive.extractfile("licenses/github.com/Azure/go-ntlmssp/LICENSE").read(),
                             b"github.com/Azure/go-ntlmssp")
            self.assertIn(b"  build/platform\n", archive.extractfile("SHA256SUMS").read())

    def test_preserve_existing(self):
        """未知旧文件不得被覆盖，路径不得指向任意用户文件。"""
        self.output.write_bytes(b"old")
        for path in (package.DEFAULT, "../security-platform-linux.tar.gz", "build/platform"):
            with self.assertRaises(ValueError):
                package.deliver(path, False)
        alternative = "build/security-platform-linux-second.tar.gz"
        with contextlib.redirect_stdout(io.StringIO()):
            package.deliver(alternative, False)
            package.deliver(alternative, True)
        self.assertEqual(self.output.read_bytes(), b"old")

    def test_trial_requires_current_build(self):
        """旧包自身校验正确也不能冒充本次构建。检查失败前不得解包、启动程序或创建数据库。"""
        with contextlib.redirect_stdout(io.StringIO()):
            package.deliver(package.DEFAULT, False)
        (self.root / "web/dist/assets/console.js").write_bytes(b"new")
        with patch.object(trial.subprocess, "run") as run, self.assertRaisesRegex(ValueError, "不一致"):
            trial.check_trial(self.output)
        run.assert_not_called()

    def test_trial_stream(self):
        """用真实 tar 和 sha256sum 校验解包与试用范围，确保外部产品程序不会随环境进入试用。"""
        run = trial.subprocess.run
        scripts = self.root / "scripts"
        scripts.mkdir()
        analysis_scripts = {"analysis_check.py", "analysis_instance.py", "analysis_sync_check.py", "analysis_listeners.py"}
        external = {"SP_TEST_NSM_BIN", "SP_TEST_NDR_BIN", "SP_TEST_NTA_BIN"}
        for name in {"smoke.py", "acceptance.py", "contract.py"} | analysis_scripts:
            (scripts / name).write_text(name)

        def check_command(command, **kwargs):
            """仅执行解包与摘要核对。到达业务检查时核对参数及脚本范围，不执行模拟程序。"""
            if command[0] in ("tar", "sha256sum"):
                return run(command, **kwargs)
            args = [trial.sys.executable, "-B", "scripts/smoke.py", option]
            self.assertEqual(command, args + (["--analysis"] if analysis else []))
            self.assertFalse(external.intersection(kwargs["env"]))
            actual = kwargs["cwd"] / "scripts"
            expected = {"acceptance.py", "smoke.py"}
            if option == "--contract":
                expected.add("contract.py")
            if analysis:
                expected.update(analysis_scripts)
                self.assertEqual(kwargs["env"]["SP_TEST_CLICKHOUSE_BIN"], str(self.output))
            self.assertEqual({path.name for path in actual.iterdir()}, expected)

        with contextlib.redirect_stdout(io.StringIO()):
            package.deliver(package.DEFAULT, False)
            # 外部产品路径故意无效，ClickHouse 只检查路径传递，不执行替身。
            env = {key: "not-a-real-program" for key in external}
            env["SP_TEST_CLICKHOUSE_BIN"] = str(self.output)
            for option, analysis in (("--business", False), ("--contract", False), ("--contract", True)):
                samples = [b'{"checked":20,"offline":true}', b'{"read_only":true,"simulated_requests":0}',
                           b'{"events":[{},{},{}]}']
                with self.subTest(option=option, analysis=analysis), patch.dict(os.environ, env), \
                        patch.object(trial.subprocess, "run", side_effect=check_command) as calls, \
                        patch.object(trial.subprocess, "check_output", side_effect=samples):
                    trial.check_trial(self.output, option == "--contract", analysis)
                    self.assertEqual(calls.call_count, 3)
                    self.assertFalse(calls.call_args.kwargs["cwd"].exists())

    def test_bounds_and_dependencies(self):
        """输入超限或依赖未经核对时停止，不因缓存里恰有同名文件而生成可用清单。"""
        program = self.root / "build/collector"
        with self.assertRaisesRegex(ValueError, "超过"):
            package.read(program, 4)
        (self.root / "go.sum").write_text("unknown v1.0.0 h1:test\n")
        with self.assertRaisesRegex(ValueError, "Go 依赖"):
            package.collect()
        self.assertFalse(self.output.exists())

    def test_offline_programs(self):
        """四个程序分别核对离线构建选项，防止收入依赖本机 C 库或带有源码目录的开发程序。"""
        for name in package.PROGRAMS:
            for field in ("CGO_ENABLED=0", "-trimpath=true"):
                with self.subTest(name=name, field=field):
                    def changed(*args):
                        """只去掉指定程序的一项构建记录，保留其他依赖和文件不变。"""
                        info = self.go(*args)
                        return info.replace(field, "") if args[-1] == name else info

                    with patch.object(package, "go", changed), self.assertRaisesRegex(ValueError, name):
                        package.deliver(package.DEFAULT, False)
                    self.assertFalse(self.output.exists())

    def test_reject_links_and_custom_inputs(self):
        """拒绝链接、自定义同名样例、额外页面资源和缺失许可，不发布部分结果。"""
        path = self.root / "examples/access.json"
        source = self.root / "saved"
        path.rename(source)
        path.symlink_to(source)
        with self.assertRaises(ValueError):
            package.collect()
        path.unlink()
        os.link(source, path)
        with self.assertRaises(ValueError):
            package.collect()
        path.unlink()
        path.write_text("{}")
        with self.assertRaisesRegex(ValueError, "合成样例"):
            package.collect()
        path.write_bytes(source.read_bytes())
        extra = self.root / "web/dist/private.txt"
        extra.write_text("local")
        with self.assertRaisesRegex(ValueError, "页面"):
            package.collect()
        extra.unlink()
        (self.root / "web/node_modules/vue/LICENSE").unlink()
        with self.assertRaises(FileNotFoundError):
            package.deliver(package.DEFAULT, False)
        self.assertFalse(self.output.exists())

    def test_bad_archive(self):
        """缺件、多件、改文、链接、重复和越界路径均不能通过，验证过程不解包。"""
        files = package.collect()
        for invalid in ("../user.txt", "/etc/config", "build/private.json"):
            with self.assertRaises(ValueError):
                package.verify(package.encode({**files, invalid: b"x"}))
        with self.assertRaisesRegex(ValueError, "摘要"):
            package.verify(package.encode({**files, "docs/OFFLINE.md": b"changed"}))
        with self.assertRaisesRegex(ValueError, "缺少"):
            package.verify(package.encode({k: v for k, v in files.items() if k != "build/collector"}))
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.REGTYPE):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode="w:gz") as archive:
                for _ in range(2):
                    item = tarfile.TarInfo("docs/OFFLINE.md")
                    item.type = kind
                    item.size = 1
                    archive.addfile(item, io.BytesIO(b"x"))
            with self.assertRaisesRegex(ValueError, "类型|重复"):
                package.verify(stream.getvalue())


if __name__ == "__main__":
    unittest.main()
