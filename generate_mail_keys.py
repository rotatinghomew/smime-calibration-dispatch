"""生成仅用于本机邮件演练的证书。

每张收件证书同时绑定实际组织、目录角色和具名收件身份。目录中的
``certificate`` 只给出材料名称，交付台会重新从证书主体核对这些字段，
而不是信任文件名或一份旁路清单。
"""
import argparse
from pathlib import Path
import subprocess

# 合成收件身份。organization 使用客户记录编号，演练中即客户的实际组织。
RECIPIENTS = {
    "lead-old": {
        "person": "p-09",
        "role": "quality-lead",
        "email": "qa@cobalt.invalid",
        "organization": "customer-cobalt",
    },
    "lead-next": {
        "person": "p-09",
        "role": "quality-lead",
        "email": "qa@cobalt.invalid",
        "organization": "customer-cobalt",
    },
    "agent": {
        "person": "p-18",
        "role": "lab-agent",
        "email": "qa@cobalt.invalid",
        "organization": "customer-cobalt",
    },
    "other": {
        "person": "p-18",
        "role": "lab-agent",
        "email": "qa@quartz.invalid",
        "organization": "customer-quartz",
    },
    "alternate": {
        "person": "p-20",
        "role": "quality-lead",
        "email": "qa@cobalt.invalid",
        "organization": "customer-cobalt",
    },
}


def openssl(*args):
    return subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


def _subject(identity):
    parts = [f"/O={identity['organization']}"]
    if identity.get("role"):
        parts.append(f"/OU={identity['role']}")
    parts.append(f"/CN={identity['person']}")
    parts.append(f"/emailAddress={identity['email']}")
    return "".join(parts)


def prepare(target, recipients=None, *, days=15, ca_days=30):
    """在尚未创建的目录中生成演练根证书与各收件证书。

    只为需要演练的收件人传入 ``recipients`` 即可构造缺证书场景。
    """
    target = Path(target)
    target.mkdir(parents=True, mode=0o700)
    openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-noenc",
            "-subj", "/O=Calibration Lab Demo/CN=Calibration Lab Demo Root",
            "-days", str(ca_days),
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", target / "root.key", "-out", target / "root.pem")
    for name, identity in (recipients or RECIPIENTS).items():
        key = target / (name + ".key")
        request = target / (name + ".csr")
        extension = target / (name + ".ext")
        openssl("req", "-new", "-newkey", "rsa:2048", "-noenc",
                "-subj", _subject(identity),
                "-keyout", key, "-out", request)
        extension.write_text("basicConstraints=critical,CA:FALSE\n"
                             "keyUsage=critical,digitalSignature,keyEncipherment\n"
                             "extendedKeyUsage=emailProtection\n"
                             f"subjectAltName=email:{identity['email']}\n", encoding="ascii")
        openssl("x509", "-req", "-in", request, "-CA", target / "root.pem",
                "-CAkey", target / "root.key", "-CAcreateserial", "-days", str(days),
                "-extfile", extension, "-out", target / (name + ".pem"))
        request.unlink()
        extension.unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="生成本机收件端的演练证书")
    parser.add_argument("target", type=Path, help="尚未创建的演练凭据目录")
    prepare(parser.parse_args().target)
