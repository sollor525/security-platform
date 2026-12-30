"""组装和核对本机 Linux 试用包。只读已有构建，不联网、不执行包内程序。"""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib


ROOT = Path(__file__).resolve().parents[1]
DEFAULT = "build/security-platform-linux.tar.gz"
MIB = 1024 * 1024
MAX_ARCHIVE = 64 * MIB
PROGRAMS = ("build/platform", "build/collector", "build/rehearsal", "build/analysis-adapter")
WEB = ("web/dist/index.html", "web/dist/assets/console.js", "web/dist/assets/console.css")

# 仅允许核对过的合成样例。即使文件名相同，也不能把本地替换过的配置和数据带入试用包。
EXAMPLES = {
    "examples/analysis/config.json": "26080a3680687ae3b30c155dae4f10154517a509226049b6b8359d8341d5c6d6",
    "examples/analysis/events.json": "e355e61b54d9241d466d94cc1b16d7874b7168e8b6cdb2f80f87f0851aeed538",
    "examples/analysis/late.json": "8a0c339e79d1175ad4f31c8d1a7c765157a7aca372a45dbed0dd48e56eafc734",
    "examples/analysis/mapping-rule.json": "196a2d0be9de5cb3f32377204c16c61482dbce91577d1e16e8afc57e74820473",
    "examples/analysis/mapping.json": "da82627ccbea3540bf2f233393ce7dfcb108f2a55b138052063fae75160ec232",
    "examples/analysis/rule.json": "1e0b391bad2ec3d09488268754cfb38fbb9e240bae1538063069138a6959e1fd",
    "examples/analysis/ndr-ng/alerts.json": "99a42a46dfdf17e4dbbb64faf826cfc0a3b171921f810586a3265504ee50472c",
    "examples/analysis/ndr-ng/config.json": "4e53f485c0a48294eacd06d7cc795765fd81db6ddd8cad8dd80e88c8d15dbf8e",
    "examples/analysis/ndr-ng/sync.json": "617cd26955e36d1bf80a388681c90dfa5d1184af42cb3c9dc7ea2bfed3402bc4",
    "examples/analysis/ndr-ng/transactions.json": "60da3624d041154c85855a263cc5eeb8f93a1385b5f5a6e477edc67e258fec93",
    "examples/analysis/nsm/config.json": "5568c6e4b3d0e41c1d1de521559d60699783e564e43163a14f0c7707aec1211c",
    "examples/analysis/nsm/events.json": "a26ff3646826f41436263f08927d2bd13d30a20a35efe5b850d440e35e06596c",
    "examples/analysis/vpp-ips/alerts.json": "46dad7778c2d8f2d276c3a5c4896729db26c2ffa2e96d6729bc02ddd9c56a4cc",
    "examples/analysis/vpp-ips/config.json": "555501bd684f36705ee6c1770420515024317c673ba85b7edef0dcc8ab88f7ee",
    "examples/analysis/vpp-segw/alerts.json": "4ab12e3d263a54f006286d47773c44a8a7ace05139b6fd85e7121e2a5ae7041e",
    "examples/analysis/vpp-segw/config.json": "4700b6b8ccf6939ca55b1781247605b4327520a77bebd22040ab8d5200fc2d8a",
    "examples/access.json": "0900a797f46bfa65ab7a5f86d10af59647c86b5e075f47c537a12db812664bb6",
    "examples/inventory.json": "1d107336caca4f225eab305ee1984d54fa594ac3602b2e2671d736048d399d40",
    "examples/knowledge.json": "c4c4b5f46c6093be710121350fda23ebdf02f62925b836f56157fc2a39cd83ac",
    "examples/operations.json": "d8d078aff9c00d4fde57b6e4eb28940bc7809eb468889b9751fc6ac03f2e4a2f",
    "examples/rehearsal.json": "5f095012662d76d454a8107270779b43e24e4ecf223cff680bee5d7ad17440e0",
    "examples/retention.json": "b15d691802bf7cb5cd3a2e792c3b8e3e08eb0b35b5bd272e93b12b222b7e14de",
    "examples/nsm/capabilities.json": "cc7c4c6104e6ee49228c1552d032fbd5d1ec125f8d5dda4d7e1147f87527acae",
    "examples/nsm/event.json": "1b43d15296165f7b1f7be288b62262c28216b0f40dfd2c99ff8994edb3eb05ef",
    "examples/nsm/page.json": "3cdd7fd36cd234f56c665a59bef16e75b0748503076df2c1aa165c5f8b81ab6b",
    "examples/regional/batch.json": "960781b438bc021ce67ebcbad2104f4faf266829b13d13adedb00646c2a0b11d",
    "examples/regional/plan.json": "0c190fcf3c6a90e7eb6bb3d6f273907010757d52751053bdb99316974123b4ad",
}

# 许可证路径随模块名固定。新增运行依赖时先核对许可，再调整此处和相应检查。
GO = {
    "github.com/Azure/go-ntlmssp", "github.com/coreos/go-oidc/v3", "github.com/go-asn1-ber/asn1-ber",
    "github.com/go-jose/go-jose/v4", "github.com/go-ldap/ldap/v3", "github.com/google/uuid", "golang.org/x/oauth2",
    "github.com/gorilla/websocket", "github.com/jackc/pgpassfile", "github.com/jackc/pgservicefile",
    "github.com/jackc/pgx/v5", "github.com/jackc/puddle/v2", "golang.org/x/crypto", "golang.org/x/sync",
    "golang.org/x/text",
}
FRONTEND = {"vue", "@vue/reactivity", "@vue/runtime-core", "@vue/runtime-dom", "@vue/shared", "@lucide/vue", "vite"}
INPUTS = {*PROGRAMS, *WEB, *EXAMPLES, "docs/OFFLINE.md", "docs/openapi.json", "docs/analysis-openapi.json",
          "docs/ANALYSIS_ADAPTER.md", "docs/ANALYSIS_SYNC.md", "docs/ANALYSIS_NTA.md", "docs/ANALYSIS_SEGW.md",
          "docs/ANALYSIS_IPS.md", "docs/ANALYSIS_NSM.md", "docs/IDENTITY_PROVIDER.md", "docs/WEBHOOK.md",
          "docs/DEVICE.md", "docs/REQUESTS.md"}
LICENSES = {name: f"licenses/{name}/LICENSE" for name in GO | FRONTEND | {"go"}}
NOTICES = {"github.com/coreos/go-oidc/v3": "licenses/github.com/coreos/go-oidc/v3/NOTICE"}
CONTENTS = INPUTS | set(LICENSES.values()) | set(NOTICES.values()) | {"VERSIONS.json", "SHA256SUMS"}


def require(condition, message):
    """遇到内容或路径不符合约定即停止，不把部分结果当作可交付的试用包。"""
    if not condition:
        raise ValueError(message)


def limit(name):
    """返回单个文件的字节上限，组包和验证时采用相同限制。"""
    if name in PROGRAMS:
        return 32 * MIB
    return 4 * MIB if name in WEB else MIB


def read(path, maximum=MIB, executable=False):
    """在读取前检查目录和文件本身。拒绝链接、特殊文件、空文件和读取中改变长度的内容。"""
    require(not any(p.is_symlink() for p in path.parents), f"目录包含链接，拒绝读取 {path}")
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, f"需要无链接的普通文件 {path}")
    require(0 < info.st_size <= maximum, f"文件为空或超过 {maximum} 字节 {path}")
    require(not executable or info.st_mode & 0o111, f"程序缺少执行权限 {path}")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        require(os.path.samestat(info, os.fstat(f.fileno())), f"文件读取前发生变化 {path}")
        data = f.read(maximum + 1)
    require(len(data) == info.st_size, f"读取期间文件发生变化 {path}")
    return data


def go(*args):
    """只读本机 Go 环境和程序内嵌的版本信息，不自动下载工具链或模块。"""
    env = dict(os.environ, GOTOOLCHAIN="local", GOPROXY="off", GOWORK="off")
    return subprocess.check_output(["go", *args], cwd=ROOT, env=env, text=True, timeout=15)


def dependencies(files):
    """从四个程序及页面锁文件取得实际依赖版本，向本次清单加入对应的原始许可。"""
    env = json.loads(go("env", "-json", "GOVERSION", "GOROOT", "GOMODCACHE"))
    versions = {"go": env["GOVERSION"]}
    files[LICENSES["go"]] = read(Path(env["GOROOT"]) / "LICENSE")
    sums = set(read(ROOT / "go.sum").decode().splitlines())
    for name in PROGRAMS:
        lines = go("version", "-m", name).splitlines()
        require(lines and lines[0].split()[-1] == versions["go"], f"Go 工具链版本与 {name} 不符")
        require(f"\tpath\tgithub.com/sollor525/security-platform/cmd/{Path(name).name}" in lines
                and "\tbuild\tGOOS=linux" in lines and "\tbuild\tGOARCH=amd64" in lines,
                f"需要对应的 Linux amd64 程序 {name}")
        # 离线试用机无需准备构建机的 C 运行库，程序中也不应附带本机源码路径。
        require("\tbuild\tCGO_ENABLED=0" in lines and "\tbuild\t-trimpath=true" in lines,
                f"请使用 CGO_ENABLED=0 go build -trimpath 重新构建 {name}")
        for line in lines:
            require(not line.startswith("\t=>"), "不能打包替换过依赖的程序")
            if not line.startswith("\tdep\t"):
                continue
            _, module, version, checksum = line.split()
            require(module in GO and versions.get(module, version) == version
                    and f"{module} {version} {checksum}" in sums, f"未经核对的 Go 依赖 {module}")
            versions[module] = version
    for name in GO:
        require(name in versions, f"缺少预期的 Go 依赖 {name}")
        # Go 缓存把大写字母转成感叹号加小写，例如 Azure 对应 !azure。包内仍使用原始模块名。
        cached = "".join("!" + c.lower() if c.isupper() else c for c in name)
        folder = Path(env["GOMODCACHE"]) / f"{cached}@{versions[name]}"
        files[LICENSES[name]] = read(folder / "LICENSE")
        if name in NOTICES:
            files[NOTICES[name]] = read(folder / "NOTICE")

    # Vue 运行模块、Lucide 图标和 Vite 注入的页面加载代码均随包提供本机许可。
    lock = json.loads(read(ROOT / "web/package-lock.json"))["packages"]
    require(set(lock[""]["dependencies"]) == {"vue", "@lucide/vue"}, "页面运行依赖已变化，请重新核对许可")
    for name in FRONTEND:
        folder = ROOT / "web/node_modules" / name
        package = json.loads(read(folder / "package.json"))
        version = lock[f"node_modules/{name}"]["version"]
        require(package["name"] == name and package["version"] == version, f"页面依赖与锁文件不符 {name}")
        versions[name] = version
        files[LICENSES[name]] = read(folder / ("LICENSE.md" if name == "vite" else "LICENSE"))
    return versions


def checksums(files):
    """对每个文件的原始字节生成 sha256sum 能直接读取的清单，固定顺序便于重复核对。"""
    return "".join(f"{hashlib.sha256(files[key]).hexdigest()}  {key}\n" for key in sorted(files)).encode()


def manifest(files, versions):
    """用本次实际程序和页面标识本机开发版，不把工作区内容误标成已发布的提交。"""
    require(isinstance(versions, dict) and set(versions) == set(LICENSES), "依赖清单不完整")
    for name, version in versions.items():
        require(isinstance(version, str) and re.fullmatch(r"[A-Za-z0-9.+-]{1,100}", version), f"版本无效 {name}")
    for name, expected in EXAMPLES.items():
        require(hashlib.sha256(files[name]).hexdigest() == expected, f"合成样例已改变，请核对 {name}")
    for name in PROGRAMS:
        require(files[name].startswith(b"\x7fELF"), f"程序格式错误 {name}")
    result = {
        "edition": "local-development",
        "build_sha256": hashlib.sha256(checksums({k: files[k] for k in PROGRAMS + WEB})).hexdigest(),
        "target": "linux/amd64",
        "database": "PostgreSQL 16",
        "api": json.loads(files["docs/openapi.json"])["info"]["version"],
        "analysis_api": json.loads(files["docs/analysis-openapi.json"])["info"]["version"],
        "dependencies": versions,
    }
    return (json.dumps(result, sort_keys=True, indent=4) + "\n").encode()


def collect():
    """按固定路径读入当前构建。构建缓存、现场资料、测试输出和数据库文件不参与遍历。"""
    files = {key: read(ROOT / key, limit(key), key in PROGRAMS) for key in INPUTS}
    for directory, names in (("web/dist", {"assets", "index.html"}), ("web/dist/assets", {"console.js", "console.css"})):
        require({p.name for p in (ROOT / directory).iterdir()} == names, f"页面出现预期之外的文件 {directory}")
    versions = dependencies(files)
    files["VERSIONS.json"] = manifest(files, versions)
    files["SHA256SUMS"] = checksums(files)
    return files


def encode(files):
    """生成固定顺序和时间的压缩包，不带入构建机的用户名、属主、修改时刻和临时路径。"""
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", mtime=0) as stream:
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name in sorted(files):
                item = tarfile.TarInfo(name)
                item.mode = 0o755 if name in PROGRAMS else 0o644
                item.size = len(files[name])
                archive.addfile(item, io.BytesIO(files[name]))
    require(output.tell() <= MAX_ARCHIVE, "压缩包超过 64 MiB")
    return output.getvalue()


def verify(data):
    """仅在内存中校验固定成员及内容，限制解压字节数，不向本机释放归档路径。"""
    maximum = 128 * MIB
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, "展开的试用包超过 128 MiB")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for item in archive:
            name = item.name
            require(name in CONTENTS and name not in files, f"意外或重复的文件 {name}")
            require(item.type == tarfile.REGTYPE and not item.pax_headers and not item.linkname
                    and 0 < item.size <= limit(name) and item.mode == (0o755 if name in PROGRAMS else 0o644),
                    f"文件类型、长度或权限不符合要求 {name}")
            files[name] = archive.extractfile(item).read()
        require(len(raw) >= archive.offset + 1024 and not any(raw[archive.offset:]), "归档末尾不完整或有额外内容")
    require(set(files) == CONTENTS, "试用包缺少必需文件")
    expected = files.pop("SHA256SUMS")
    require(expected == checksums(files), "文件摘要校验失败")
    versions = json.loads(files["VERSIONS.json"])["dependencies"]
    require(files["VERSIONS.json"] == manifest(files, versions), "版本清单与包内程序或页面不符")


def deliver(name, verify_only):
    """已有相同包直接复用。首次创建时只发布已核对的完整文件，目标已存在时绝不覆盖。"""
    require(re.fullmatch(r"build/security-platform-linux(?:-[A-Za-z0-9_-]{1,40})?\.tar\.gz", name),
            "路径须为 build/security-platform-linux.tar.gz 或带有短标识的同目录试用包")
    target = ROOT / name
    if verify_only:
        data = read(target, MAX_ARCHIVE)
        verify(data)
    else:
        data = encode(collect())
        verify(data)
        if os.path.lexists(target):
            require(read(target, MAX_ARCHIVE) == data, "已有文件内容不同，请保留旧包并另选 --archive 路径")
        else:
            # 在目标目录独占创建临时文件，硬链接仅用于原子发布，退出上下文即移除临时名。
            with tempfile.NamedTemporaryFile(dir=target.parent) as stage:
                stage.write(data)
                stage.flush()
                os.link(stage.name, target)
    print(f"{hashlib.sha256(data).hexdigest()}  {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="只核对现有试用包，不要求构建环境")
    parser.add_argument("--archive", default=DEFAULT, help=f"试用包路径，默认 {DEFAULT}")
    options = parser.parse_args()
    try:
        deliver(options.archive, options.verify)
    except (OSError, EOFError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError, zlib.error) as error:
        sys.exit(f"离线试用包检查失败，{error}")
