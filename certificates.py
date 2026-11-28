"""核对本机演练证书的链、用途、邮箱和具名收件身份。

目录只给出材料名称。这里从证书本身读取实际组织、角色、具名人和邮箱，
再用 OpenSSL 验证证书链及 ``smimeencrypt`` 用途，避免把同名文件当作授权。
"""
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
import subprocess


class CertificateProblem(Exception):
    """证书不能用于当前收件身份。``reason`` 供交付台记录本地原因。"""

    def __init__(self, reason, detail=""):
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class CertificateFacts:
    path: str
    fingerprint: str
    organization: str | None
    role: str | None
    person: str | None
    emails: tuple[str, ...]
    extended_key_usages: tuple[str, ...]
    key_usages: tuple[str, ...]
    is_ca: bool


def _openssl(*args, check=True):
    result = subprocess.run(["openssl", *map(str, args)],
                            check=False, capture_output=True, text=True)
    if check and result.returncode != 0:
        raise CertificateProblem("openssl_failed",
                                 (result.stderr or result.stdout).strip())
    return result


def _split_dn(value):
    """拆分 RFC2253 主题，保留反斜杠转义的逗号。"""
    fields, current, escaped = [], [], False
    for char in value:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            current.append(char)
            escaped = True
        elif char == ",":
            fields.append("".join(current))
            current = []
        else:
            current.append(char)
    fields.append("".join(current))
    return [field for field in fields if field]


def _parse_dn(text):
    fields = {}
    for item in _split_dn(text):
        if "=" not in item:
            continue
        key, value = item.split("=", 1)
        fields.setdefault(key.strip().lower(), []).append(value.replace("\\,", ","))
    return fields


def _one(fields, name):
    values = fields.get(name.lower(), [])
    return values[0] if len(values) == 1 else None


def _extension(path, name):
    result = _openssl("x509", "-in", path, "-noout", "-ext", name, check=False)
    if result.returncode != 0:
        return ""
    return result.stdout


@lru_cache(maxsize=256)
def _read_facts(path_string, _mtime_ns, _size):
    path = Path(path_string)
    subject = _openssl("x509", "-in", path, "-noout", "-subject",
                       "-nameopt", "RFC2253").stdout.strip()
    subject = subject.split("=", 1)[1] if subject.lower().startswith("subject=") else subject
    fields = _parse_dn(subject)

    emails_text = _openssl("x509", "-in", path, "-noout", "-email", check=False).stdout
    emails = tuple(line.strip() for line in emails_text.splitlines() if line.strip())

    fingerprint_text = _openssl("x509", "-in", path, "-noout",
                                "-fingerprint", "-sha256", check=False).stdout
    fingerprint = ""
    if "=" in fingerprint_text:
        fingerprint = fingerprint_text.split("=", 1)[1].strip().replace(":", "").upper()

    eku_text = _extension(path, "extendedKeyUsage").lower()
    ku_text = _extension(path, "keyUsage").lower()
    basic_text = _extension(path, "basicConstraints").lower()

    def listed(text, english, oid):
        return english in text or oid in text

    ekus = []
    if listed(eku_text, "e-mail protection", "1.3.6.1.5.5.7.3.4"):
        ekus.append("emailProtection")
    for label, english, oid in (
            ("serverAuth", "tls web server authentication", "1.3.6.1.5.5.7.3.1"),
            ("clientAuth", "tls web client authentication", "1.3.6.1.5.5.7.3.2"),
            ("codeSigning", "code signing", "1.3.6.1.5.5.7.3.3"),
            ("anyExtendedKeyUsage", "any extended key usage", "2.5.29.37.0")):
        if listed(eku_text, english, oid):
            ekus.append(label)

    key_usages = []
    for label, english in (
            ("digitalSignature", "digital signature"),
            ("keyEncipherment", "key encipherment"),
            ("keyAgreement", "key agreement"),
            ("keyCertSign", "certificate sign"),
            ("cRLSign", "crl sign")):
        if english in ku_text:
            key_usages.append(label)

    is_ca = "ca:true" in basic_text

    return CertificateFacts(
        path=str(path),
        fingerprint=fingerprint,
        organization=_one(fields, "o"),
        role=_one(fields, "ou"),
        person=_one(fields, "cn"),
        emails=emails,
        extended_key_usages=tuple(ekus),
        key_usages=tuple(key_usages),
        is_ca=is_ca,
    )


def inspect(path):
    """读取证书事实，不建立信任。"""
    path = Path(path)
    try:
        stat = path.stat()
    except OSError as error:
        raise CertificateProblem("certificate_missing", str(error)) from error
    try:
        return _read_facts(str(path), stat.st_mtime_ns, stat.st_size)
    except CertificateProblem:
        raise
    except Exception as error:  # 无法解析的 DER/PEM
        raise CertificateProblem("certificate_unreadable", str(error)) from error


def verify_chain(path, ca_file, expected_email=None):
    """验证链、有效期与 S/MIME 加密用途，并核对收件邮箱。"""
    path = Path(path)
    if not path.is_file():
        raise CertificateProblem("certificate_missing", str(path))
    command = ["verify", "-purpose", "smimeencrypt", "-CAfile", str(ca_file)]
    if expected_email:
        command += ["-verify_email", expected_email]
    command.append(str(path))
    result = _openssl(*command, check=False)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise CertificateProblem("chain_or_purpose_invalid",
                                 (result.stderr or result.stdout).strip())


def verify_recipient(path, ca_file, *, email, organization, role, person):
    """证书必须同时通过链/用途/邮箱与实际组织、角色、具名身份。"""
    facts = inspect(path)
    verify_chain(path, ca_file, expected_email=email)

    if facts.is_ca:
        raise CertificateProblem("recipient_is_ca")
    if "emailProtection" not in facts.extended_key_usages:
        raise CertificateProblem("purpose_not_email",
                                 "证书扩展密钥用途不含 emailProtection")
    if facts.key_usages and not {"keyEncipherment", "keyAgreement"} & set(facts.key_usages):
        raise CertificateProblem("purpose_not_encryption",
                                 "证书密钥用途不能用于 S/MIME 加密收件")
    if not email or email.casefold() not in {value.casefold() for value in facts.emails}:
        raise CertificateProblem("email_mismatch",
                                 f"证书邮箱 {facts.emails!r} 与 {email!r} 不符")
    for name, actual, expected in (
            ("organization_mismatch", facts.organization, organization),
            ("role_mismatch", facts.role, role),
            ("person_mismatch", facts.person, person)):
        if actual != expected:
            raise CertificateProblem(name, f"证书为 {actual!r}，要求 {expected!r}")
    if not facts.fingerprint:
        raise CertificateProblem("fingerprint_missing")
    return facts
