"""本地交付台命令行。

发件人用它选择校准包、查看各部分能否转交、跟进缺证书的接收人、发起交付
并核对实际到达的版次。所有时间都是演练开始后的秒数；状态写入独立的本地
目录，``inputs/`` 保持只读。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from delivery_desk import Desk, DeskError
from delivery_model import ModelError, Sources
from mail_delivery import Inbox, MailRelay


def _emit(value):
    print(json.dumps(value, ensure_ascii=False, indent=2, default=str))


def _parser():
    parser = argparse.ArgumentParser(description="本地校准包交付台")
    parser.add_argument("--inputs", type=Path,
                        default=Path(__file__).with_name("inputs"),
                        help="合成来源目录（只读）")
    parser.add_argument("--keys", type=Path, required=True,
                        help="演练证书目录（含 root.pem 与 <name>.pem）")
    parser.add_argument("--ca", type=Path,
                        help="演练根证书，默认 <keys>/root.pem")
    parser.add_argument("--state", type=Path, default=Path("delivery-state"),
                        help="交付台本地状态目录")
    parser.add_argument("--at", type=int, required=True,
                        help="演练秒数，所有授权判断以此时点为准")
    parser.add_argument("--relay", type=Path,
                        help="本机邮件端观测文件；提供后可演练投递")
    parser.add_argument("--inbox", type=Path,
                        help="本机收件目录，默认 <state>/../inbox")
    commands = parser.add_subparsers(dest="operation", required=True)

    commands.add_parser("list", help="列出校准包与来源")
    plan = commands.add_parser("plan", help="查看一个校准包的交付计划")
    plan.add_argument("package")
    plan.add_argument("--contract")
    plan.add_argument("--customer")
    approve = commands.add_parser("approve", help="为单个部分和版次登记发信批准")
    approve.add_argument("--case", required=True)
    approve.add_argument("--revision", type=int, required=True)
    approve.add_argument("--part", required=True)
    approve.add_argument("--customer", required=True)
    approve.add_argument("--contract")
    approve.add_argument("--recipient", action="append", required=True)
    approve.add_argument("--code")
    send = commands.add_parser("send", help="组包并按发信批准发起交付")
    send.add_argument("approval")
    send.add_argument("--prepare", action="store_true", help="只组包，不登记投递")
    send.add_argument("--outcome", choices=["accepted", "rejected_unseen", "unknown"])
    query = commands.add_parser("query", help="查询一次去向不明的投递")
    query.add_argument("dispatch")
    commands.add_parser("recheck", help="证书/接收人变化后重新判断本地未受理信封")
    commands.add_parser("notices", help="生成撤回后的受影响通知")
    notice = commands.add_parser("notice", help="按合同独立联络地址发普通复检通知")
    notice.add_argument("package")
    notice.add_argument("--deliver", action="store_true")
    received = commands.add_parser("received", help="解密本机收到的邮件并核对版次")
    received.add_argument("dispatch")
    received.add_argument("--person", required=True)
    commands.add_parser("status", help="查看本地批准、投递和通知状态")
    return parser


def _desk(args, with_relay=False):
    ca = args.ca or (args.keys / "root.pem")
    inbox = Inbox(args.inbox or (args.state.parent / "inbox"), args.keys, ca)
    relay = MailRelay(args.relay, inbox) if (with_relay and args.relay) else None
    desk = Desk(Sources.load(args.inputs), args.keys, ca, args.state, inbox=inbox)
    return desk, relay, inbox


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        desk, relay, inbox = _desk(args, with_relay=True)
    except ModelError as error:
        print(f"来源不可用: {error}", file=sys.stderr)
        return 2

    try:
        if args.operation == "list":
            _emit({"sources": {
                "packages": {key: {"case": row["case"], "revision": row["revision"],
                                   "parts": sorted(row["pieces"])}
                             for key, row in desk.sources.packages.items()},
                "contracts": {key: {"case": row["case"], "customer": row["customer"],
                                    "parts": sorted(row["parts"])}
                              for key, row in desk.sources.contracts.items()
                              if "parts" in row},
            }})
        elif args.operation == "plan":
            _emit(desk.plan_dict(args.package, args.at, args.contract, args.customer))
        elif args.operation == "approve":
            _emit(desk.approve(case=args.case, revision=args.revision, part=args.part,
                               recipients=args.recipient, at=args.at,
                               customer=args.customer, contract_key=args.contract,
                               code=args.code))
        elif args.operation == "send":
            if args.prepare:
                _emit(desk.prepare(args.approval, args.at))
            else:
                outcome = args.outcome or ("accepted" if relay else "unknown")
                _emit(desk.send(args.approval, args.at, outcome, relay))
        elif args.operation == "query":
            _emit(desk.resolve_unknown(args.dispatch, args.at, relay))
        elif args.operation == "recheck":
            _emit(desk.recheck(args.at))
        elif args.operation == "notices":
            _emit(desk.withdrawal_notices(args.at, deliver=bool(relay), relay=relay))
        elif args.operation == "notice":
            _emit(desk.send_notice(args.package, args.at, deliver=args.deliver,
                                   relay=relay))
        elif args.operation == "received":
            _emit(desk.verify_received(args.dispatch, args.person, inbox))
        elif args.operation == "status":
            _emit(desk.status(args.at))
    except (DeskError, ModelError) as error:
        _emit({"error": error.reason, "detail": error.detail})
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
