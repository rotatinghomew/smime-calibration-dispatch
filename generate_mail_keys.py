"""生成仅用于本机邮件演练的证书。"""
import argparse
from pathlib import Path
import subprocess

RECIPIENTS = {
    "lead-old": "qa@cobalt.invalid",
    "lead-next": "qa@cobalt.invalid",
    "agent": "qa@cobalt.invalid",
    "other": "qa@quartz.invalid",
    "alternate": "qa@cobalt.invalid",
}


def openssl(*args):
    return subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


def prepare(target):
    target = Path(target)
    target.mkdir(parents=True, mode=0o700)
    openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-noenc",
            "-subj", "/CN=Calibration Lab Demo Root", "-days", "30",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-keyout", target / "root.key", "-out", target / "root.pem")
    for name, email in RECIPIENTS.items():
        key = target / (name + ".key")
        request = target / (name + ".csr")
        extension = target / (name + ".ext")
        openssl("req", "-new", "-newkey", "rsa:2048", "-noenc",
                "-subj", "/CN=" + name + "/emailAddress=" + email,
                "-keyout", key, "-out", request)
        extension.write_text("basicConstraints=critical,CA:FALSE\n"
                             "keyUsage=critical,digitalSignature,keyEncipherment\n"
                             "extendedKeyUsage=emailProtection\n"
                             f"subjectAltName=email:{email}\n", encoding="ascii")
        openssl("x509", "-req", "-in", request, "-CA", target / "root.pem",
                "-CAkey", target / "root.key", "-CAcreateserial", "-days", "15",
                "-extfile", extension, "-out", target / (name + ".pem"))
        request.unlink()
        extension.unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="生成本机收件端的演练证书")
    parser.add_argument("target", type=Path, help="尚未创建的演练凭据目录")
    prepare(parser.parse_args().target)
