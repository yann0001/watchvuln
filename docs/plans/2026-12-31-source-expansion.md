# WatchVuln 数据源扩展与通知改进计划

2026-12-31 · 讨论稿 · [代码基线 76a0b04](https://github.com/yann0001/watchvuln/tree/76a0b042aefda951b5d1abf4ae057eeae29157c9)

优先修复 CISA KEV 批量更新时的漏采，再接入 GitHub 安全公告和厂商补丁信息。衡量改进效果时，先看新增覆盖了多少独立公告、能否给出修复版本，以及同一事件是否重复打扰用户。

## 改造前的现状与依据

基线版本的命令行默认启用 8 个来源，分别是阿里云 AVD、奇安信、OSCS、微步、Seebug、Struts2、CISA KEV 和启明星辰。长亭已有采集器，命令行默认关闭，但[配置文件的空来源列表](../../ctrl/config.go)会包含长亭。新增来源应允许显式选择，并为两种配置入口提供一致的说明。

以下是 2026-12-31 对公开数据的抽样。源站可修订历史记录，样本只反映核查时的情况。

| 来源 | 观察结果 | 对采集的影响 |
| --- | --- | --- |
| [CISA KEV](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | 2026.12.30 版中有 22 条记录的收录日期为 12 月 16 日 | [采集器](../../grab/kev.go)下载全表后按日期排序，常规轮询只保留前 10 条。同日新增超过 10 条时可能漏采 |
| [OSCS](https://www.oscs1024.com/cm) | 当前接口首页返回 10 条，最新公开日期为 8 月 8 日 | 仅检查请求成功和返回条数，会把长期不变的列表视为正常 |
| [长亭](https://stack.chaitin.com/vuldb/index) | 抽样 15 条，9 条高危，标题均不含中文，12 条有中文摘要 | [基线筛选](https://github.com/yann0001/watchvuln/blob/76a0b042aefda951b5d1abf4ae057eeae29157c9/grab/chaitin.go)要求标题含中文，直接启用仍会过滤这批记录 |
| [Seebug RSS](https://www.seebug.org/rss/new) | 原始 XML 和解析器均返回 3 条，未发现下一页链接 | 订阅的固定条数或时间窗口尚未确认，需要持续观察 |
| [GitHub 安全公告](https://docs.github.com/en/rest/security-advisories/global-advisories) | 按 UTC 发布时间从 12 月 2 日至 31 日采样，已审核、未撤回的 Critical 公告有 46 条，涉及 40 个独立 CVE，另有 6 条没有 CVE。44 条至少有一个受影响包给出了首个修复版本 | 以 GHSA 编号保留无 CVE 的公告，同时记录软件包和修复版本。统计截止采样时，12 月 31 日尚未结束 |

## 第一批　修复现有来源

- [x] **CISA KEV**　按完整目录的 CVE 集合计算差异，保留收录日期和最近一次成功同步状态。初次迁移先对账，历史缺口单独汇总，默认不向群里补发。正常轮询期间积压的新增记录应在恢复后继续处理。
- [x] **数据新鲜度**　在[健康快照](../../internal/health/health.go)中区分最近成功请求、最新公告和最近发现新记录的时间。OSCS 先按 30 天设置提醒阈值。没有可靠时间时标记未知，单个来源异常不阻塞其余来源。
- [ ] **微步与奇安信**　微步优先保留上游明确提供的 CVE，缺失时再从标题提取格式完整的编号。多编号分别保存，缺失时继续使用来源键。奇安信兼容“技术细节公开”和“技术细节公布”两种标签，保留原等级门槛。
- [x] **长亭**　默认开启，首次仅建基线。之后推送所有符合高危或严重门槛的新增记录，不限制语言，沿用 CVE 去重。自检分别统计中文标题、仅摘要含中文和无中文内容的命中情况。
- [ ] **Seebug 与启明星辰**　每周核对 Seebug RSS 原始条数、去重编号、入库差异和可用日志。启明星辰同时检查正文解析率和等级识别率。遇到验证页或无法识别的图片，记录异常或保留未知级别。

验收用例采用合成数据。同一批 22 条 KEV 应全部入库，乱序重放和进程重启后不重复推送。模拟一次中途失败，重试后差异归零。持续返回相同旧列表时，新鲜度告警可以单独触发和恢复。RSS 以 0、3 和超过 3 条分别测试，空响应可识别，正常结果不得截断。

## 第二批　新增三个来源

| 顺序 | 接入方式 | 首轮范围和验收条件 |
| --- | --- | --- |
| 1 | [GitHub Global Security Advisories](https://docs.github.com/en/rest/security-advisories/global-advisories) | 先覆盖 Go、npm、Maven、PyPI，按修改时间增量同步已审核公告。验证分页、相同时间戳、多软件包、无 CVE、撤回与修复版本变更 |
| 2 | [微软 MSRC Security Updates API](https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API) | 读取 CVRF 月度文档和后续修订，按产品及修复信息聚合。分开保存首次发布与修订时间，避免把整份月报当作当月新增 |
| 3 | [VulnCheck KEV](https://docs.vulncheck.com/community/vulncheck-kev/faq) | 在取得账号并核对使用条款、配额后启用。只记录防御所需的编号、来源、确认时间与证据链接。与 CISA 对照，重复确认合并展示 |

三个来源均先以只入库模式试运行。首轮建立基线，完整写入后才推进同步进度。限流、超时、格式变化和凭据缺失要可见，且不得把响应正文或凭据写入日志。新增来源与长亭全部启用后可达到 12 个来源，实际数量由配置和授权决定。

## 第三批　按事件合并通知

[现有推送逻辑](../../ctrl/ctrl.go)会跳过已推送的记录。默认开启跨源 CVE 去重时，其他来源已推送的同一 CVE 也会被跳过。计划保留原记录与推送标志，增加事件历史，区分首次披露、首次确认在野利用、首次提供适用修复版本和公告撤回。

| 事件 | 建议通知方式 |
| --- | --- |
| 已通知的 CVE 首次确认遭到在野利用 | 立即发送一次升级提醒，说明新增事实及来源。第二个目录确认同一事实时只补充佐证 |
| 新的高风险公告且命中关注产品或软件包 | 发送即时卡片，列出影响范围、修复版本及公告原文 |
| 厂商补丁、修复版本或一般高危公告更新 | 按产品合并为每日摘要。已推公告撤回或更正时关联原通知 |
| 低相关、重复或只有分数波动 | 仅更新记录，不单独发送 |

以来源公告编号幂等入库，跨源仅通过明确的 CVE 或别名关联。一个公告涉及多个 CVE 时保留各自关系，不按相似标题自动合并。通知按事件和目标渠道分别记录结果，只重试失败渠道。

[EPSS](https://www.first.org/epss/data) 用于辅助排序，[CISA Vulnrichment](https://github.com/cisagov/vulnrichment) 提供 SSVC 等补充信息。分数变化不能单独证明已发生在野利用。回放测试需覆盖同一 CVE 跨源重复、风险升级、撤回、重启及部分渠道失败。

## 第四、五批　按需扩展

| 批次 | 候选来源 | 启用条件 |
| --- | --- | --- |
| 四　厂商公告 | [GitLab 补丁发布](https://docs.gitlab.com/releases/patches/)、VMware VMSA、[Cisco PSIRT](https://developer.cisco.com/docs/psirt/)、[FortiGuard PSIRT](https://www.fortiguard.com/psirt)、[华为 PSIRT](https://www.huawei.com/cn/psirt/vul-response-process)、Apache 其他项目 | 根据用户关注的产品逐项接入。核实官方订阅方式、授权、最近更新时间、适用版本与修复版本 |
| 五　开源及发行版 | [OSV](https://google.github.io/osv.dev/data/)、[openEuler CSAF](https://repo.openeuler.org/security/data/csaf/advisories/)、[Red Hat](https://access.redhat.com/security/) | 按生态、软件包和发行版匹配，先测与 GHSA 的重合度。未经授权不向外部接口提交私有依赖清单 |
| 五　中文补充 | [CNNVD](https://www.cnnvd.org.cn/)、[CNVD](https://www.cnvd.org.cn/)、360CERT、阿里云安全公告、[腾讯云漏洞情报服务](https://cloud.tencent.com/document/product/1758/102672) | 先确认自动化访问和数据使用许可。评估中文修复建议、国内编号关联及增量价值，付费服务需单独授权 |

## 验收与回退

1. 每个来源用离线样本覆盖正常、空结果、异常格式、重复和恢复场景。对照[现有回归检查](../../.github/workflows/checks.yml)，把新增离线测试纳入持续集成。线上自检只读，不写业务库、不发通知。
2. 对照同一时间段的公开公告与入库结果，分别记录独立编号数、其他来源未覆盖数、修复版本覆盖率、延迟和重复通知数。无 CVE 的公告按来源编号单列。区分尚未轮询、已撤回、采集缺失和推送过滤，避免把已入库但未推送的记录算作漏采。
3. 每次只为一个新来源开放通知。回退时可单独关闭该来源或新规则，保留原有去重键、历史推送标志和同步进度。恢复后验证旧记录不重发、后续新增仍可正常提醒。
