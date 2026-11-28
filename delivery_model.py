"""从合成来源解析合同、时点任命和具名收件身份。

所有查询都显式接收演练秒数 ``at``。目录记录按修订生效时间生效，任命记录按
``from`` 生效时间切换；只有在该时点之前或当时出现的记录才会参与判断。
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


class ModelError(Exception):
    def __init__(self, reason, detail=""):
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class Contract:
    key: str
    case: str
    customer: str
    parts: dict[str, tuple[str, ...]]
    contact_mail: str


@dataclass(frozen=True)
class Appointment:
    key: str
    case: str
    customer: str
    effective_from: int
    allowed: dict[str, tuple[str, ...]]


@dataclass(frozen=True)
class Identity:
    key: str
    customer: str
    person: str
    role: str
    email: str
    certificate: str
    revision: int
    at: int


@dataclass(frozen=True)
class Withdrawal:
    key: str
    customer: str
    person: str
    certificate: str
    revision: int
    at: int


@dataclass(frozen=True)
class Package:
    key: str
    case: str
    revision: int
    pieces: dict[str, str]


@dataclass
class Sources:
    """已加载的只读合成来源。"""

    directory: dict[str, dict] = field(default_factory=dict)
    contracts: dict[str, dict] = field(default_factory=dict)
    packages: dict[str, dict] = field(default_factory=dict)
    mail: dict[str, dict] = field(default_factory=dict)

    @classmethod
    def load(cls, inputs: Path) -> "Sources":
        inputs = Path(inputs)
        loaded = cls()
        attributes = {"directory": "directory", "contracts": "contracts",
                      "calibration_packages": "packages", "mail_service": "mail"}
        for name, attribute in attributes.items():
            path = inputs / (name + ".json")
            try:
                with path.open(encoding="utf-8") as stream:
                    value = json.load(stream)
            except OSError as error:
                raise ModelError("inputs_missing", f"{path}: {error}") from error
            except ValueError as error:
                raise ModelError("inputs_invalid", f"{path}: {error}") from error
            if not isinstance(value, dict):
                raise ModelError("inputs_invalid", f"{path}: 顶层必须是对象")
            setattr(loaded, attribute, value)
        return loaded

    # ------------------------------------------------------------- 合同和任命
    def contract(self, case: str, customer: str) -> Contract:
        found = []
        for key, row in self.contracts.items():
            if "parts" not in row:
                continue
            if row.get("case") != case or row.get("customer") != customer:
                continue
            found.append(Contract(
                key=key,
                case=row["case"],
                customer=row["customer"],
                parts={label: tuple(roles) for label, roles in row["parts"].items()},
                contact_mail=row.get("contact_mail", ""),
            ))
        if not found:
            raise ModelError("no_contract", f"没有覆盖 {case}/{customer} 的合同")
        if len(found) > 1:
            raise ModelError("ambiguous_contract", f"{case}/{customer} 有多份合同")
        return found[0]

    def contract_for_key_or_customer(self, case: str, customer: str) -> Contract:
        if customer in self.contracts and self.contracts[customer].get("case") == case:
            return self.contract(case, self.contracts[customer]["customer"])
        return self.contract(case, customer)

    def appointment(self, case: str, customer: str, at: int) -> Appointment:
        candidates = []
        for key, row in self.contracts.items():
            if not row.get("allowed") or row.get("case") != case or row.get("customer") != customer:
                continue
            if row.get("from", 0) > at:
                continue
            candidates.append(Appointment(
                key=key,
                case=row["case"],
                customer=row["customer"],
                effective_from=row.get("from", 0),
                allowed={role: tuple(persons) for role, persons in row["allowed"].items()},
            ))
        if not candidates:
            raise ModelError("no_appointment",
                             f"{case}/{customer} 在 {at} 没有生效的任命")
        return max(candidates, key=lambda item: (item.effective_from, item.key))

    def package(self, key: str) -> Package:
        row = self.packages.get(key)
        if row is None:
            raise ModelError("no_package", f"找不到校准包 {key}")
        return Package(key=key, case=row["case"], revision=row["revision"],
                       pieces=dict(row["pieces"]))

    def packages_for_case(self, case: str) -> list[Package]:
        return [Package(key=key, case=row["case"], revision=row["revision"],
                        pieces=dict(row["pieces"]))
                for key, row in self.packages.items() if row.get("case") == case]

    def packages_for_revision(self, case: str, revision: int) -> list[Package]:
        return [item for item in self.packages_for_case(case) if item.revision == revision]

    def package_for_part(self, case: str, revision: int, part: str) -> Package:
        matches = [item for item in self.packages_for_revision(case, revision)
                   if part in item.pieces]
        if not matches:
            raise ModelError("no_package_for_approval",
                             f"{case} 版次 {revision} 没有部分 {part}")
        if len(matches) > 1:
            raise ModelError("ambiguous_package",
                             f"{case} 版次 {revision} 的 {part} 对应多个包")
        return matches[0]

    def latest_revision(self, case: str) -> int | None:
        revisions = [item.revision for item in self.packages_for_case(case)]
        return max(revisions) if revisions else None

    def controlled_pieces(self, case: str, contract: Contract) -> list[tuple[str, str]]:
        """该案件所有合同中登记的受控内容片段。"""
        pieces = []
        for package in self.packages_for_case(case):
            for label in contract.parts:
                if label in package.pieces:
                    pieces.append((package.key, package.pieces[label]))
        return pieces

    # ------------------------------------------------------------- 目录身份
    def withdrawals(self, customer: str, at: int,
                    person: str | None = None) -> list[Withdrawal]:
        items = []
        for key, row in self.directory.items():
            if row.get("withdrawn") is not True:
                continue
            if row.get("customer") != customer or row.get("at", 0) > at:
                continue
            if person is not None and row.get("person") != person:
                continue
            if not row.get("certificate"):
                continue
            items.append(Withdrawal(
                key=key, customer=row["customer"], person=row.get("person", ""),
                certificate=row["certificate"], revision=row.get("revision", 0),
                at=row.get("at", 0),
            ))
        return items

    def is_withdrawn(self, customer: str, person: str, certificate: str, at: int) -> bool:
        return any(item.certificate == certificate
                   for item in self.withdrawals(customer, at, person))

    def identities(self, customer: str, at: int,
                   person: str | None = None) -> list[Identity]:
        """每个 (person, role) 在给定时点的当前记录。"""
        current: dict[tuple[str, str], tuple[int, int, str, Identity]] = {}
        for key, row in self.directory.items():
            if row.get("customer") != customer or row.get("at", 0) > at:
                continue
            if not row.get("role") or not row.get("person") or not row.get("certificate"):
                continue
            if person is not None and row["person"] != person:
                continue
            identity = Identity(
                key=key, customer=row["customer"], person=row["person"],
                role=row["role"], email=row.get("email", ""),
                certificate=row["certificate"],
                revision=row.get("revision", 0), at=row.get("at", 0),
            )
            rank = (identity.revision, identity.at, key)
            slot = (identity.person, identity.role)
            if slot not in current or rank > current[slot][:3]:
                current[slot] = (*rank, identity)
        return [entry[-1] for entry in sorted(current.values(),
                                              key=lambda item: (item[-1].person, item[-1].role))]

    def identity(self, customer: str, person: str, role: str | None, at: int) -> Identity | None:
        matches = [item for item in self.identities(customer, at, person)
                   if role is None or item.role == role]
        if len(matches) > 1:
            raise ModelError("ambiguous_identity", f"{person}/{role} 有多个当前身份")
        return matches[0] if matches else None

    # ------------------------------------------------------------- 发信端记录
    def approvals(self, at: int | None = None) -> list[dict]:
        items = []
        for key, row in self.mail.items():
            if "approval" not in row:
                continue
            if at is not None and row.get("at", 0) > at:
                continue
            items.append({"key": key, **row})
        return items

    def outbounds(self, at: int | None = None) -> list[dict]:
        items = []
        for key, row in self.mail.items():
            if "dispatch" not in row or "recipients" not in row:
                continue
            if at is not None and row.get("at", 0) > at:
                continue
            items.append({"key": key, **row})
        return items

    def dispatch_events(self, dispatch: str, at: int | None = None) -> list[dict]:
        items = []
        for key, row in self.mail.items():
            if row.get("dispatch") != dispatch or "state" not in row:
                continue
            if not row.get("state"):
                # 只有带状态的记录才是邮件端回执；出站记录由 outbounds 读取。
                continue
            if at is not None and row.get("at", 0) > at:
                continue
            items.append({"key": key, **row})
        return sorted(items, key=lambda item: (item.get("at", 0), item["key"]))

