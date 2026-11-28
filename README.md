# 校准包的 S/MIME 收件人核验

质量部门发送的校准附件、客户角色、收件身份和邮件观察都是合成资料。在本机生成演练证书，临时私钥仅由演练收件人使用。

## 联调资料

`inputs/` 中每份 JSON 以该来源自己的记录编号为键。记录编号作用于对应来源，检测时可同时查询原始编号与业务引用。相关内容均为合成，回环只读来源用于本机开发。

- `contracts.json`。合同以校准单和客户组织为范围。每一附件部分要求的角色组合单独列出。通知邮箱只用于不含控制内容的普通复检通知。
- `directory.json`。person 为实际接收人，邮箱可相同，certificate 指资料目录对应的材料名称。证书版本与目录版本独立，withdrawn 是记录的撤回事实。生成的证书用于实际 S/MIME 联调，目录继续保有合成的授权关系。
- `calibration_packages.json`。同一 case 可以发出多个版次。pieces 是分段内容，包含合成测量数值或复检文本。内容标签用于对照合同的 parts。
- `mail_service.json`。发件端记录发送批准、校准单版次与实际使用的证书。投递引用由发件端与邮件端共用。accepted 表示邮件端接收，rejected_unseen 表示明确没有接收，unknown 只说明当前查询没有确证。时间为自演练开始的秒数。

## 交付台

`delivery_cli.py` 在本机把来源、收件证书和投递状态组合成一个只读来源之外的本地交付台。状态目录由 `--state` 指定，`inputs/` 从不写入。

每个信封只发给一名具名接收人。收件证书必须同时通过链、有效期、`smimeencrypt` 用途、邮箱，以及证书主体中的实际组织（`O`）、合同角色（`OU`）和具名接收人（`CN`）；文件名和目录登记都不能代替这些事实。

```bash
# 生成演练根证书与五个收件证书
python3 generate_mail_keys.py /tmp/demo-mail-keys

# 列出校准包；查看某包的逐部分计划（含扣留部分与缺证书的接收人）
python3 delivery_cli.py --keys /tmp/demo-mail-keys --at 27 list
python3 delivery_cli.py --keys /tmp/demo-mail-keys --at 27 plan new

# 为单个部分和版次登记发信批准，接收人必须覆盖该部分的全部必需角色
python3 delivery_cli.py --keys /tmp/demo-mail-keys --at 27 approve \
  --case cal-402 --revision 12 --part raw --customer customer-cobalt \
  --recipient p-18 --recipient p-20 --code send-12

# 组包并按批准发起交付；有 --relay 时 accepted 必须由本机邮件端实际留下原始邮件
python3 delivery_cli.py --keys /tmp/demo-mail-keys --at 28 \
  --relay /tmp/demo-mail-keys/../relay.json send send-12 --outcome accepted

# 证书或接收人变化后重新判断仍在本地的信封；查询去向；核对实际到达的版次
python3 delivery_cli.py --keys /tmp/demo-mail-keys --at 31 recheck
python3 delivery_cli.py --keys /tmp/demo-mail-keys --at 32 query d-8
python3 delivery_cli.py --keys /tmp/demo-mail-keys --at 33 received send-12-12-02 --person p-20
```

投递状态的处理规则：

- `accepted`：邮件端已实际接收，永不重发；即使后来证书被撤回，也不视为可以从对方“收回”。`notices` 会按受影响的信封、接收人和内容定位需要通知的具名人，并把通知加密到其当前可用证书；通知正文不含校准内容、其他接收人或扣留说明。
- `rejected_unseen`：明确没有接收。可在同一发信批准仍覆盖同一版次、同一接收人的前提下重新组包；若接收人名单或版次变化，必须先取得新的发信批准。
- `unknown`：只说明当前没有确证。暂停该批准的重发，先 `query` 首次投递的去向；`query` 不生成新信封。
- 证书轮换但仍是同一具名接收人时，`recheck` 按当前证书重做本地未发出的信封；邮件端已经离开本地或明确未接收的旧信封只删除本地密文并记录原因，不会仅换信封重试。
- 同一邮箱可能是实验室共同收件箱。交付台按具名接收人分别生成信封，不会把同一邮箱上两个人的访问范围合并；没有权利的收件人既不能解密，也不出现在他人的收件人清单、正文或标题中。

普通复检通知走合同中的 `contact_mail`，不以附件形式附带校准内容；若通知文本包含该案件受控部分的型号编号或测量数值，交付台拒绝发送。

## 运行

使用 CPython 3.11。邮件演练需要 OpenSSL 3。收件人证书随演练生成，有效期从生成当日计算。

查看来源或读取一项观测。

```bash
python3 source_reader.py show
python3 source_reader.py show contracts customer-A
python3 source_reader.py serve --port 8172
```

读取端只监听回环地址。使用 `GET /observations` 列出来源，`GET /observations/{source}` 读一份原始资料，`GET /observations/{source}/{record}` 取一项记录。未登记的来源或记录返回 404。通过 `--inputs` 可以连接另一组相同格式的本地资料。

执行资料与联调入口检查。

```bash
python3 -m unittest discover -s tests -v
```

## 证书材料

在临时目录中运行 `python3 generate_mail_keys.py /tmp/demo-mail-keys`。目标目录必须尚未创建。生成的钥匙只用于本机合成收件端。
