---
name: history-issue-miner-zh
description: >-
  本机历史问题全量挖掘与防泄题建库 Skill：通过第 0 步本机动态探查数据源、
  100% 覆盖守恒门禁、实体保真脱敏、两层 SQLite 增量总库（事件表 + 根因总表 + 水位表），
  以及无剧透回测微题库导出（无缝对接 honest-eval），把散落在各端 AI 日志、本地 Git 返工、
  评审打回和问题备忘里的真实翻车沉淀成唯一可查可复用的问题库。适用于“挖历史问题”
  “建问题数据库”“审计 AI 日志或 Git 返工”“导出历史回测题库”；不用于单次修小 bug、
  常规代码搜索或云端 SaaS 日志聚合。
---

# 本机历史问题全量挖掘与建库（`history-issue-miner-zh`）

面向任意开发者的**纯本机私有、零写死路径**历史问题采矿与建库技能包——把散落在自己电脑里的 AI 对话日志、Git 修复/回滚记录、评审打回意见和问题备忘，沉淀进**唯一一个可长期增量更新的 SQLite 问题总库**，并一键导出无剧透真题给 [`honest-eval`](https://github.com/noah-yeow/honest-eval) 做防自欺回测。

内置零外部依赖资产（纯 Python 3 标准库；以下路径均相对本 Skill 目录）：
- `templates/schema.sql`：两层 SQLite + 可选 FTS5 全文检索表结构（`root_issues`、`issue_events`、`scan_watermarks`、`scanned_files`、`db_meta`）
- `templates/source-manifest-example.json`：第 0 步数据源清单示例
- `scripts/redactor.py`：每库独立 HMAC-SHA256 实体保真脱敏器 + 用户可配保密词硬拦截
- `scripts/miner_db.py`：命令行工具（`discover` / `init` / `ingest` / `query` / `stats` / `export-eval` / `verify`）

---

## 0. 不可突破的隐私与只读硬底线

1. **上游数据源 100% 只读**：绝不修改、移动或删除用户的聊天日志、Git 仓库或笔记目录。
2. **严格本机私有**：生成的 `issues.db`、`sources.json` 和 `exports/` 留在本地；未经用户明确确认且通过脱敏体检，绝不推送到公开仓库或上传云盘。
3. **绝不绕过加密或权限控制**：加密的桌面端缓存（如系统钥匙串加密数据库）与纯云端网页记录，必须在 `scan_watermarks` 中诚实挂牌为“不可读边界”，严禁破解或绕过鉴权。
4. **保密词条默认硬拦截（Fail-Closed）**：任何路径或内容命中用户配置的 `sealed_patterns` 的文件或提交，入库前直接拦截，只记入 `sealed_or_unreadable_count`，绝不存储其内容；后续新增保密词时，下次 `ingest` 会自动清除历史命中并重扫。

---

## 1. 第 0 步 · 动态探查本机数据源（严禁写死个人路径）

不要假设别人的电脑路径和你一样。每次在新机器上启动，**必须先做动态探查**：

1. 在用户指定的工作区目录下运行只读探查命令，并将清单与总库存放在独立于任何项目 Git 仓的固定私有目录（如 `~/history-issue-db/`）：
   ```bash
   python3 scripts/miner_db.py discover --workspace <用户工作区路径> --out ~/history-issue-db/sources.json
   ```
   脚本会自动探查 macOS / Linux / Windows 上常见的 JSONL AI 工具日志目录（`~/.claude/projects`、`~/.codex/sessions`、`~/.gemini/antigravity/brain`、`~/.cursor/projects` 等）、工作区下非软链 Git 仓库，以及用户额外指定的 `--extra-log-dir` / `--review-dir` / `--notes-file`（Windows 下若无 `python3` 可用 `py -3`）。
2. 用大白话把探查到的**数据源清单**呈报给用户：
   - 每个数据源的路径、文件数量、预计磁盘体积；
   - 客观读不到的**云端/加密边界**；
   - 建议一个固定的本机持久化总库目录（如 `~/history-issue-db/`，绝不按日期到处散建一次性目录）。
3. **等用户确认 `sources.json`**（勾选 `enabled` 开关、是否设置 `watermark_cutoff` 增量起点、是否填写保密词 `sealed_patterns`）后再执行入库。**若在云端大模型驱动的助手中运行，请让用户直接在本机终端手工编辑 `sources.json` 填写敏感 `sealed_patterns`（若仓库或目录名本身涉密，也建议让用户直接在自己终端跑 `discover`）；用户填写保密词后，助手严禁再次读取或打印 `sources.json`，只能把该文件路径传给 `ingest` 和 `verify`。**

---

## 2. 第 1 步 · 覆盖守恒门禁 + 本地实体保真脱敏

1. **零静默丢失（`conservation_ok = 1`）**：每个数据源里发现的每一份文件或每一次提交，必须且只能落入唯一一个桶：
   $$\text{发现总数} = \text{已入库} + \text{确认噪声} + \text{密封或不可读}$$
   精确数字记入 `scan_watermarks`（守恒按文件/提交粒度记账；单个已入库文件里的坏 JSONL 行会被安全跳过而不中断整文件）。如需抽查 `filtered_noise` 样本，应由用户本人在本机终端查看，或先经 `matches_sealed()` 与 `EntityRedactor.redact()` 脱敏过滤后再交给助手——绝不让云端助手直读未脱敏原始日志。
2. **先本地脱敏，再入库或送大模型**：
   - 使用 `scripts/redactor.py` 清除 PEM/PGP 私钥（含截断块与孤立 `END` 片段）、JWT、常见厂商 API 密钥/令牌、URI 密码、`Authorization`/`Bearer`/`Cookie` 头、常见键值对密钥、本机主目录用户名（含 Windows/WSL/Git Bash 及 Claude Code `-Users-<name>-` 编码路径）、邮箱、中国大陆手机号与带 `+1`/`+44` 前缀的美英手机号、中国身份证号及银行卡号。
   - 必须**实体保真且不可逆**：用每库独立随机 HMAC-SHA256 密钥生成确定性标签（`[EMAIL_A1B2C3D4E5]` 与 `[EMAIL_9F8E7D6C5B]` 保持区分且无法从导出包暴力反推），禁止全部扁平抹成 `[REDACTED]` 破坏上下文逻辑。`issues.db`（POSIX 默认 `0600` 权限）严格留在本机，切勿外发原始 `.db` 文件。
   - 每次 `verify` 运行 `scan_for_leaks()` 复核“内置规则 0 泄漏检出”；规则之外的内部专有名词或自定义凭据请配置到 `sealed_patterns`（NFKC 归一化、不区分大小写的字面子串，非正则或通配符）。

---

## 3. 第 2 步 · 两层结构化 SQLite 总库（唯一真源）

在固定目录维护唯一数据库 `issues.db`，包含四张核心表加本地元数据表 `db_meta`（仅本机保存 HMAC 密钥与持久化保密词）：

1. **`issue_events`（具体翻车事件表 · 最细颗粒度）**：
   - 统一归入 4 大类 `problem_kind`：`code_bug`（代码缺陷）、`ai_behavior`（AI 行为与思维盲点）、`workflow_tool`（工具/环境/流程卡顿）、`decision_preference`（表达与决策偏好冲突）。
   - 记录发现渠道 `detection_channel`：`user_correction`、`review_rejection`、`git_rework`、`tool_error`、`repeat_loop`、`notes_entry`、`semantic_mining`、`manual`。
   - **防泄题隔离字段**：把 `raw_input_redacted`（当时原输入）、`raw_bad_output_redacted`（AI 当时错产出）和 `human_correction_redacted`（你的纠偏原话）**严格分列存放**；只有三者齐全且有效时才标 `eval_ready = 1`。
2. **`root_issues`（根因总表 · 面向修复与决策）**：
   - 把反复出现的同类事件归并到同一个 `root_issue_id`，由程序自动重算 `occurrence_count`、`first_seen`、`last_seen`。
   - 记录治理出口 `solution_track`（`harden_guardrails` 写确定性护栏 / `non_deterministic` 非确定性提示词优化 / `decision_distill` 偏好沉淀 / `one_off_fix` 一次性修复 / `triage_needed` 待分诊）与闭环状态 `status`（`open` / `in_progress` / `fixed_unverified` / `verified_closed` / `wont_fix`）。
3. **`scan_watermarks` 与 `scanned_files`（按文件增量状态与守恒表）**：
   - 通过 `scanned_files` 仅记录每个文件的 `(带密钥 HMAC 相对路径摘要, mtime_ns, 大小, 分桶, 读取失败标记)`（不存明文相对路径），并配合 `scan_watermarks` 记录总账、脱敏后的源路径与 Git 仓 `HEAD` 提交号：补放进来的旧时间戳文件与恢复权限后的不可读文件绝不漏扫，追加/修改日志自动原地更新（UPSERT），重复运行保证 **0 重复**。
   - *日志清理、保密优先与挂载安全*：若上游工具自动清理了旧日志文件，下次 `ingest` 会同步移除对应派生事件（如需长期保留请先归档日志；`source_key` 为空的 `manual` / `semantic_mining` 记录不会随文件同步被删，除非命中 `sealed_patterns`）。若源目录暂时不可达、意外变空（如未挂载磁盘）或子目录遍历遇权限错误，则保留已有记录并报错退出——但**新增 `sealed_patterns` 触发的保密清除永远优先**，即使对应源目录离线也会先清除库内命中条目。

---

## 4. 第 3 步 · 两阶段抽取（先快跑确定性规则，再按需语义深读）

1. **第一阶段：确定性规则抽取（秒级、零模型成本）**：
   ```bash
   python3 scripts/miner_db.py ingest --manifest ~/history-issue-db/sources.json --db ~/history-issue-db/issues.db
   python3 scripts/miner_db.py verify --db ~/history-issue-db/issues.db --manifest ~/history-issue-db/sources.json
   ```
   自动抓取工具报错、单会话同签名死循环（`>= 3` 次）、Git `fix`/`revert`/`hotfix` 返工与高频热点文件（同文件 `>= 4` 次修复）、评审打回（`BLOCK` / `REVISE_REQUIRED`）、备忘/收件箱条目及显式用户纠偏。
   - 对高频异常检测规则，汇报前应抽样复核（如区分等待后台任务时的正常静默让出与真正的静默空回复）：必须先经 `matches_sealed()` + `EntityRedactor.redact()` 脱敏过滤，或由用户本人在本机终端核对原始样本。
2. **第二阶段：可选大模型语义深读（挖委婉不满与隐性盲点）**：
   - *助手与大模型数据流透明声明*：本 Skill 的 Python 脚本零网络外发；但若通过云端大模型编程助手执行，助手读取的命令输出、`sources.json` 或文件内容均可能发往模型服务商。
   - 关键词规则抓不到委婉追问、隐性思维盲点或礼貌纠偏。
   - *严格本地分片验净门禁（注意：`verify` 仅校验 `issues.db`，不校验外部分片文件）*：送大模型前，必须先在本地对分片逐条执行（a）`matches_sealed()` 保密拦截、（b）`EntityRedactor.redact()` 实体保真脱敏、（c）对最终分片字节同时运行 `matches_sealed()` 与 `scan_for_leaks()`（任一命中立即中止，绝不外发）。
   - 强制要求模型逐字引用分片里的 `source_ref`，回收时先逐条核验 `source_ref` 真实存在于分片索引（拒收编造引用），再通过 Python 调用 `miner_db.insert_event(..., source_type="semantic_mining", detection_channel="semantic_mining")` 与 `refresh_root_aggregates()` 入库（严禁手写原始 SQL 绕过脱敏、保密与聚合重算），最后重跑 `verify`。
   - 汇报时必须如实分账说明：哪些是规则抽取结果，哪些是语义深读结果，哪些仍受限于云端/加密边界。

---

## 5. 第 4 步 · 导出无剧透微题库（对接 `honest-eval`）与验收入口

1. **一键导出无剧透回测题库（上限 `<= 30` 条，传入更大 `--limit` 自动截断到 30）**：
   ```bash
   python3 scripts/miner_db.py export-eval --db ~/history-issue-db/issues.db --out ~/history-issue-db/exports/eval-pack --limit 20
   ```
   - `blind_cases.json`：仅含未剧透的 `raw_input_redacted`、`raw_bad_output_redacted` 和中性元数据（不透明 `case_id`、`project` 字段默认匿名化的 `[PROJECT_...]` 标签、`occurred_at`）；**严格剥离 `human_correction_redacted` 以及由纠偏反推的事后标签（`root_issue_id`、`problem_kind`、`severity`）**；连续多轮纠错的后续轮次自动标为 `eval_ready = 0` 且同一会话最多抽 1 条，杜绝跨轮泄题。注意对话正文里出现的项目名仍可能保留，敏感项目请加入 `sealed_patterns`。
   - `answer_key.json`：单独存放隔离后的 `human_correction_redacted`、原始项目名及事后标签（`root_issue_id`、`problem_kind`、`severity`、`title`、`source_ref`），仅在盲测跑完开盒评分时使用。**盲测回放前请仅复制 `blind_cases.json` 到干净的隔离目录，并确保回放代理无法访问 `~/history-issue-db/`（含 `issues.db`、`answer_key.json`、`sources.json`）及本机原始 AI/Git 日志。**
   - `manifest.json`：记录题数、0 剧透校验结果与 SHA-256 校验值（刻意不写入 `--kind`/`--project` 事后过滤条件，防旁路剧透）。
   - *提醒*：`query` 全文检索会同时匹配 `human_correction_redacted`，做盲测前请勿先对考题运行 `query`。
2. **交付前必过硬体检**：
   每次入库后必跑 `python3 scripts/miner_db.py verify --db ~/history-issue-db/issues.db --manifest ~/history-issue-db/sources.json`（首次建库后紧接复跑一次 `ingest` 实证 0 重复）。只有 `verify` 返回退出码 0（数据库完整、100% 覆盖守恒、0 保密词命中、内置规则 0 隐私密钥泄漏检出、全文索引与聚合计数 0 漂移）才允许向用户报告通过。
