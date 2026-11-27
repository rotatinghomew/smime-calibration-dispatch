# 校准包的 S/MIME 收件人核验

质量部门发送的校准附件、客户角色、收件身份和邮件观察都是合成资料。在本机生成演练证书，临时私钥仅由演练收件人使用。

## 联调资料

`inputs/` 中每份 JSON 以该来源自己的记录编号为键。记录编号作用于对应来源，检测时可同时查询原始编号与业务引用。相关内容均为合成，回环只读来源用于本机开发。

- `contracts.json`。合同以校准单和客户组织为范围。每一附件部分要求的角色组合单独列出。通知邮箱只用于不含控制内容的普通复检通知。
- `directory.json`。person 为实际接收人，邮箱可相同，certificate 指资料目录对应的材料名称。证书版本与目录版本独立，withdrawn 是记录的撤回事实。生成的证书用于实际 S/MIME 联调，目录继续保有合成的授权关系。
- `calibration_packages.json`。同一 case 可以发出多个版次。pieces 是分段内容，包含合成测量数值或复检文本。内容标签用于对照合同的 parts。
- `mail_service.json`。发件端记录发送批准、校准单版次与实际使用的证书。投递引用由发件端与邮件端共用。accepted 表示邮件端接收，rejected_unseen 表示明确没有接收，unknown 只说明当前查询没有确证。时间为自演练开始的秒数。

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
