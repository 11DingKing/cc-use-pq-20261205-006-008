# 联院密文交接站

实验室把已经形成的结果交给有权复核的协作单位。交接站保存密文和交接证据，记录何时接受提交、授权下载以及最终由谁确认。报告正文由发送方在本地封装、由收件方在本地开封。项目用不透明二进制文件表示报告。

## 运行

运行环境使用 Node.js 22.23.4 和 npm 10.9.9，无第三方包。测试与验收使用 OpenSSL 生成短期合成证书。服务与请求工具在回环地址运行，双方都校验证书，传输使用 TLS 1.3。服务端证书需包含 IP 地址 `127.0.0.1` 的主体备用名。CA、证书和私钥从参数指定的本地文件读取。`--ca` 文件在信任更替期间可同时包含新旧两个根，服务启动时逐一打印每个根在信任时刻表中的阶段。将服务器数据库、收件日记和私钥保存在各自受限的目录中。

```sh
npm start -- serve --database relay.sqlite --port 8443 --cert server.pem --key server.key --ca ca.pem
npm test
npm run build
npm run acceptance
```

验收启动实际服务和收件程序，在独立临时目录验证不可信证书失败、密文重复提交、接收站重启后的交接、未领取完的对象停止可用、既有收讫记录的复核，以及两套合成根之间的分阶段信任更替：停新阶段只完成在办业务、根退出后只取历史结果、已提交回执可取回、旧领取票须换合格证书重新认证、服务换根后旧客户端失败关闭。

## 登记与发件

先用 `fingerprint --cert <文件>` 计算证书 SHA-256 指纹。通过 `admin enrol --database <库> --input <JSON>` 登记 `operator`、`institution`、`role` 和 `fingerprint`。角色为 `sender` 或 `recipient`。同一经办人可登记多个证书。登记不改变证书本身的链验证，撤销指定登记后既有 TLS 连接也不能再使用该证书办理请求。撤销命令是 `admin disable`，输入含 `fingerprint`。

使用 `admin create` 建立跨机构通道。输入含 `route`、`sender`、`recipient`、`purpose`、`sealingKey`、`maxLifetimeMs`、`enabled`。用途为 `review` 或 `verification`。收件人将标准 base64 编码的 X25519 SPKI DER 公钥交给管理员，私钥由收件方保管。使用 `admin revise` 传入通道编号、`expectedRevision` 及更新后的用途、公钥、最长有效期和可用性。通道两端的身份始终由创建记录确定。修订要求当前版本匹配，生效后旧版本中尚无正式收讫的包不能再领取。

发送方经 HTTPS 获取通道描述并保存为本地 JSON。用 `seal --route <描述文件> --input <报告> --out <密文文件> --expires <UTC毫秒>` 生成待发件。可传入 32 位小写十六进制 `--request`，默认生成随机值。每次业务提交持有同一密文文件用于重试。原文上限 256 KiB，包头绑定通道、通道版本、提交号、用途、收件公钥指纹及有效截止时间。密文封装使用临时 X25519 密钥、HKDF-SHA-256 与 AES-256-GCM。服务端在未知正文的条件下核对包结构、摘要、当前通道和提交身份。

## 传输信任更替

交接站可以把传输信任从一套根更替到另一套根，过程分明确阶段。管理员先用 `fingerprint --cert <根证书>` 计算根指纹，再用 `admin trust --database <库> --input <JSON>` 登记，输入含 `root`、`label`、`phase`。阶段只能前进：`active`（现役）→ `closing`（停新）→ `retired`（已退出）。重复提交同一阶段是幂等的，回退被拒绝。每次登记和过渡都写入管理历史，可用 `admin history` 复核。

每次连接所属的根由客户端证书的签名密码学判定，同一操作员名或同一条路线不足以证明对方已换到新根。未登记根上的连接一律得到 `trust_unregistered`。各阶段资格如下：

| 阶段 | 发新件、申请领取 | 完成在办业务（下载、收讫、撤回） | 历史结果 |
| --- | --- | --- | --- |
| `active` | 允许 | 允许 | 允许 |
| `closing` | 拒绝 `trust_closing` | 允许 | 允许 |
| `retired` | 拒绝 `trust_retired` | 拒绝 `trust_retired` | 允许 |

历史结果包括全部读取操作、已存在交接的重复提交，以及已提交最终回执的重复确认——根退出后已提交的回执仍然拿得回。领取票在签发时记录所属根；根退出后该票不能再下载密文，也不再阻塞同一经办人换用合格证书重新领取。不带 `--input` 执行 `admin trust --database <库>` 可查询时刻表和每张未完结领取票的处置：`continuable`（可接续）、`reauthenticate`（须重新认证开始）、`expired` 或 `disabled`。事件中的 `root` 字段保留每个交接事实发生时的信任依据，`admin reconcile` 会核对领取票与事件记录的根仍在时刻表上且相互一致。

客户端始终用 `--ca` 指定的根校验服务身份，失败即结束，不退化为不校验身份的连接。`collect` 输出带 `verifiedBy`，说明本次实际依据哪个根完成校验。过渡期间若服务证书尚未换根，客户端的 `--ca` 文件需同时包含新旧根。

从早期版本升级时数据库自动迁移到版本 2（新增 `trust_roots` 表与 `leases.root` 列）。迁移前签发的领取票没有根记录，仍按原规则生效；迁移后所有连接都必须落在已登记的根上。

## HTTPS 请求

`call` 可发起协议请求，指定 `--address`、`--cert`、`--key`、`--ca`、`--path`，写入时另加 `--method POST --input <JSON>`。可通过 `--out` 保存成功响应。读取和写入都按证书查经办人权限，所有响应禁止缓存。写操作使用 UTF-8 `application/json`，请求体上限 360 KiB。API 的操作编号为正整数，错误响应带 `error` 和 `message`。

| 方法与路径 | 说明 |
| --- | --- |
| `GET /v1/routes` | 查询当前经办人可见通道，支持 `after` 和 `limit`。 |
| `GET /v1/routes/:route` | 取得当前通道用途、收件公钥、最长有效期与版本。 |
| `GET /v1/routes/:route/backlog` | 按版本查询等待、领取中、历史授权下载和终态数量。 |
| `POST /v1/deliveries` | 上传整个密文包。同身份同原件重试返回原交接编号，改包复用提交号失败。 |
| `GET /v1/deliveries` | 按编号倒序分页，`after` 为上一页的 `next`，`limit` 至多 100。 |
| `GET /v1/deliveries/:id` | 读取当前交接状态及密文摘要。 |
| `GET /v1/deliveries/:id/history` | 按事件编号正序查询，继续查询时把 `next` 传给 `after`。 |
| `POST /v1/deliveries/:id/claim` | 指定 32 位小写十六进制 `claim`，开启至多 30 秒的领取票。 |
| `GET /v1/deliveries/:id/content?lease=...` | 使用前一步领取票下载密文和摘要。 |
| `POST /v1/deliveries/:id/receipt` | 提交 `lease`、`envelopeDigest` 和 `outcome`。已核对取得为 `accepted`，无法开封可明确记为 `unreadable`。 |
| `POST /v1/deliveries/:id/withdraw` | 发件方撤回尚未终结的交接，提交 `reason`，取值 `superseded-copy`、`wrong-context` 或 `sender-request`。 |

领取票绑定证书和交接编号。过期或撤销后，另一个合格证书可以重新领取，此前的授权记录保留。下载日志证明服务批准释放，并不证明远端已保存文件。收讫和撤回是互斥的提交状态。已经发出的文件可能位于收件设备，撤回操作限制后续服务端领取。已签收结果支持原证书、原票据、原摘要和同一结果重试。

## 收件、恢复与对账

可用 `collect --address <服务地址> --cert <证书> --key <TLS私钥> --ca <CA> --opening-key <解封私钥> --journal <本地日记库> --delivery <交接编号> --out <目标文件>` 一次完成领取、核验、保存与收讫。目标文件以仅当前系统用户可读写的权限创建。收件日记不会存入正文或密钥。出现请求中断，用同一证书、地址、库和输出位置再次执行。若文件已核验且已持久保存，工具按原领取票补办收讫。旧票失效而交接仍可用时，重新领取并确认原内容。如果本地已有无关文件，收件停止并保护已有文件。

也可以手工下载后使用 `open --input <下载响应文件> --key <解封私钥> --out <目标文件>`。核验及保存成功后再提交收讫。管理员可执行 `admin history` 查登记和交接操作，使用 `admin reconcile --database <库> --delivery <交接编号>` 核对存储摘要、历史通道、领取票、事件与终态是否一致。对账只读取当前库里的持久证据，发现不一致时报告异常且以非零状态退出。
