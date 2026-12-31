# history-issue-miner（本机历史问题全量挖掘与防泄题建库 Skill）

面向 AI 编程助手用户的**本机私有历史问题挖掘、去重入库与无剧透回测导出**技能包——把散落在各端 AI 聊天日志、本地 Git 修复/回滚提交、独立评审打回记录与问题备忘里的真实踩坑，统一沉淀成**一个可长期增量更新的 SQLite 历史问题总库**，并可直接导出给姐妹仓库 [`honest-eval`](https://github.com/noah-yeow/honest-eval) 做防自欺回测。

适用于 Claude Code、Codex、Antigravity 及所有支持 `SKILL.md` 规范的 AI 编程助手（支持 Claude Code、Codex、Antigravity、Cursor JSONL 日志目录及通用 JSONL 日志；不直接解析 Cursor 的 SQLite `state.vscdb`）；配套脚本**零外部依赖**（纯 Python 3 标准库即可运行；Windows 下若无 `python3` 可用 `py -3` 或 `python`）。

**语言:** [English](README.md) | 中文

---

## 为什么需要它？

用 AI 写代码、做项目久了，你电脑里其实藏着成千上万条真实翻车线索，但几乎没人能查、能用、能拿来回测，常见卡点有四个：
- **写死路径换台电脑就废**：直接写死某个人的本机日志路径，别人根本跑不起来；
- **一次性长文报告几天就过时**：100 KB 的大总结没法按项目检索、没法自动去重，也跟踪不了哪条已修、哪条复发；
- **静默跳过制造“假全量”**：漏扫、跳过加密文件或机器日志却不记账，误以为扫全了；
- **直接喂日志会泄密，拿复盘总结当考题会剧透**：原始日志里有密钥和个人隐私，而把事后纠偏混进考题会让回测彻底失效。

`history-issue-miner` 用**“第 0 步本机动态探查 + 零依赖双层 SQLite 总库”**一次解决这四个问题。

## 五步核心工作流

1. **第 0 步 · 动态探查本机数据源（零写死路径）**：让使用者本机的 AI 先只读探测这台电脑装了哪些 AI 工具（Claude Code、Codex、Cursor、Antigravity 等）、工作区里有哪些本地 Git 仓库与评审文档，列出文件数、预计体积和客观读不到的云端/加密边界，生成可读可改的 `sources.json` 清单，**经用户勾选确认后再读取**。
2. **第 1 步 · 覆盖守恒门禁 + 实体保真脱敏**：每个被发现的文件必须且只能落入唯一一个桶（`发现总数 == 已入库 + 确认噪声 + 密封或不可读`，静默丢失严格为 0）；内置规则在本地对常见密钥、隐私信息与本机主目录用户名做脱敏，并用每库独立随机密钥的 HMAC-SHA256 生成不可逆实体标签（`[EMAIL_A1B2C3D4E5]` 与 `[EMAIL_9F8E7D6C5B]` 保持区分、绝不扁平抹成 `[REDACTED]`）；用户自定义的 `sealed_patterns` 保密词条按 Fail-Closed 硬拦截（新增保密词时自动重扫并清除历史命中）。
3. **第 2 步 · 两层结构化 SQLite 总库**：
   - `issue_events`（具体事件表）：留住最细现场，严格拆分脱敏后的原始输入、AI 错产出，以及**单独隔离存放的人工纠偏原话**；
   - `root_issues`（根因总表）：自动归并重复根因、统计复发次数、区分治理出口（写确定性护栏 / 非确定性提示词优化 / 偏好沉淀 / 一次性修复）和闭环状态；
   - `scan_watermarks` & `scanned_files`（增量水位与按文件状态表）：在 `scanned_files` 中仅存每个文件的带密钥 HMAC 相对路径摘要、时间、大小与分桶（不存明文相对路径），配合 `scan_watermarks` 记录总账与每个 Git 仓的 `HEAD` 提交号，补入旧文件或恢复权限文件不漏扫，重复运行 **0 重复**。
4. **第 3 步 · 两阶段抽取**：先跑秒级免费的确定性规则抽取（工具报错、同错循环、Git 返工热点、按显式 `VERDICT:` 行的评审打回、显式打断纠偏），再按需对脱敏验净后的分片跑大模型语义深读，挖出委婉不满与隐性思维盲点。
5. **第 4 步 · 一键导出无剧透微题库（无缝衔接 `honest-eval`）**：单次导出自动封顶 **30 条**（传入更大 `--limit` 会自动截断到 30）；考题文件 `blind_cases.json` 严格剥离人工纠偏及事后标签（`root_issue_id` / `problem_kind` / `severity`），默认匿名化项目名（`[PROJECT_...]`）并使用不透露来源的不透明 `case_id`，连续多轮纠偏自动禁入 `eval_ready` 并按会话去重防跨轮串题，答案隔离存放在 `answer_key.json`，附 SHA-256 校验清单。

---

## 仓库结构

```text
skills/
├── history-issue-miner/                    # 英文版 Skill（适合英文工作流）
│   ├── SKILL.md
│   ├── agents/openai.yaml
│   ├── templates/
│   │   ├── schema.sql                      # 两层 SQLite + FTS5 表结构
│   │   └── source-manifest-example.json    # 第 0 步数据源清单示例
│   └── scripts/
│       ├── redactor.py                     # 实体保真脱敏器 + 保密硬拦截
│       └── miner_db.py                     # 零依赖 CLI（探查/入库/检索/统计/导出/体检）
└── history-issue-miner-zh/                 # 中文版 Skill（适合中文工作流）
    ├── SKILL.md
    ├── agents/openai.yaml
    ├── templates/
    │   ├── schema.sql
    │   └── source-manifest-example.json
    └── scripts/
        ├── redactor.py
        └── miner_db.py
tests/
└── test_miner.py                           # 自动化安全、守恒与幂等单测
```

> 安装时按你的主要工作语言**二选一**即可（`history-issue-miner-zh` 或 `history-issue-miner`），避免双份同时触发。

---

## 安装使用

### 方式一：使用 Skills CLI（支持 Claude Code / Codex / Cursor 等）

```bash
# 安装中文版
npx skills add noah-yeow/history-issue-miner --skill history-issue-miner-zh

# 安装英文版
npx skills add noah-yeow/history-issue-miner --skill history-issue-miner
```

### 方式二：手动复制

克隆本仓库后，把 `skills/history-issue-miner-zh`（或 `skills/history-issue-miner`）复制到你所用工具的 skills 目录即可：
- **Claude Code**：`~/.claude/skills/history-issue-miner-zh` 或项目内 `.claude/skills/history-issue-miner-zh`
- **Codex / 通用 Agent Skills**：`~/.agents/skills/history-issue-miner-zh` 或项目内 `.agents/skills/history-issue-miner-zh`

---

## 命令行快速上手

以下命令默认在仓库根目录运行（若已复制到单个 Skill 目录内运行，将脚本路径简写为 `scripts/miner_db.py`；Windows 下若无 `python3` 可用 `py -3`）：

```bash
# 1. 第 0 步：只读自动探查本机 AI 日志与本地 Git 仓库，生成清单（建议固定放到 ~/history-issue-db/）
# 可按需附加：--review-dir 评审目录、--notes-file 问题备忘、--extra-log-dir KIND:PATH
python3 skills/history-issue-miner-zh/scripts/miner_db.py discover \
  --workspace ~/projects \
  --review-dir ~/projects/reviews \
  --notes-file ~/projects/ISSUES.md \
  --extra-log-dir generic_jsonl:~/custom-logs \
  --out ~/history-issue-db/sources.json

# 2. 审阅并按需勾选 sources.json（可配置保密词 sealed_patterns），然后执行增量入库
python3 skills/history-issue-miner-zh/scripts/miner_db.py ingest --manifest ~/history-issue-db/sources.json --db ~/history-issue-db/issues.db

# 3. 全库体检（SQLite 完整性 + 100% 覆盖守恒 + 内置规则 0 密钥/隐私/保密残留）
python3 skills/history-issue-miner-zh/scripts/miner_db.py verify --db ~/history-issue-db/issues.db --manifest ~/history-issue-db/sources.json

# 4. 查看全景统计或按关键词检索
python3 skills/history-issue-miner-zh/scripts/miner_db.py stats --db ~/history-issue-db/issues.db
python3 skills/history-issue-miner-zh/scripts/miner_db.py query --db ~/history-issue-db/issues.db --q "超时" --limit 20

# 5. 导出无剧透的 honest-eval 回测微题库（上限 30 条，超出自动截断）
# 盲测前请只把 blind_cases.json 复制到干净隔离目录，并隔绝回放代理对 ~/history-issue-db/ 及原始日志的访问
python3 skills/history-issue-miner-zh/scripts/miner_db.py export-eval --db ~/history-issue-db/issues.db --out ~/history-issue-db/exports/eval-pack --limit 20
```

## 适用边界与安全模型说明

- **内置脱敏基于规则模式，不能替代人工复核**：`scripts/redactor.py` 内置覆盖 PEM/PGP 私钥（含截断块与孤立 `END` 片段）、JWT、常见厂商 API 密钥/令牌（`sk-`、`ghp_`、`glpat-`、`hf_`、`npm_`、`pypi-`、`xox*`/`xapp-`、`AIza`/`ya29.`/`GOCSPX-`、`AKIA`/`ASIA` 等）、URI 密码、`Authorization`/`Bearer`/`Cookie` 请求头（含 JSON 转义与多段 Cookie）、常见键值对密钥、本机主目录用户名（macOS/Linux/WSL/Git Bash/Windows 与 Claude Code `-Users-<name>-` 编码路径）、邮箱、中国大陆手机号与带 `+1`/`+44` 前缀的美英手机号、中国身份证号及银行卡号。自由文本里的人名、自定义内部代号或非标准凭据请加入 `sealed_patterns`（按 NFKC 归一化、不区分大小写的字面子串匹配，非正则或通配符），对外分享导出包前仍建议人工抽检。
- **总库、HMAC 密钥、权限、水位路径与保密词严格留在本机**：`issues.db` 在 POSIX 系统上创建和每次打开都会强制设为 `0600` 权限（Windows 依赖用户目录继承 ACL），本地 `db_meta` 表保存每库随机生成的 HMAC 密钥及明文 `sealed_patterns`，`scan_watermarks` 会保留脱敏后的本机源目录路径（`scanned_files` 与 `source_key` 仅存带密钥 HMAC 摘要，不存原始相对路径）；`issues.db`（含 SQLite 同目录 `-wal`/`-shm` 伴随文件）、`sources.json` 和 `answer_key.json` 均仅限本机私有，切勿分享原始 `.db` 文件（分享数据库等同于同时交出 HMAC 密钥，会削弱导出标签防暴力反推保护）。
- **默认匿名化项目名与严格答案隔离**：`export-eval` 导出的 `blind_cases.json` 默认把 `project` 字段中的非 `general` 项目名匿名化为 `[PROJECT_...]` 并使用不透明 `case_id`（仅在纯本机自测需看原项目名时才传 `--no-anonymize-project`）。注意自由文本或对话正文里出现的项目名仍可能保留，敏感项目请加入 `sealed_patterns`。开始盲测回放前，请**仅复制 `blind_cases.json` 到干净的隔离目录**，并确保回放代理无法访问 `~/history-issue-db/`（含 `issues.db`、`answer_key.json`、`sources.json`）及本机原始 AI/Git 日志。
- **大模型与助手数据流边界**：本 Skill 的 Python 脚本（`discover` / `ingest` / `verify` / `query` / `stats` / `export-eval`）本身**零网络请求**、纯本地执行；但若你通过云端大模型驱动的编程助手（如 Claude Code、Codex）来跑流程，**助手读取的任何文件内容或命令输出（包括 `sources.json`、`stats`/`query` 输出）都可能发往对应模型服务商**。添加敏感 `sealed_patterns` 请直接在本机终端手工编辑 `sources.json`（若仓库目录名本身涉密，也建议直接在本机终端运行 `discover`，编辑后不要再让助手重读 `sources.json`），切勿把未脱敏原始日志读进云端助手上下文；且 `verify` **仅体检 `issues.db` 数据库，不校验外部 Pass 2 分片文件**——若要送分片给大模型深读，必须先在本地脚本里依次执行（a）`matches_sealed()` 拦截、（b）`EntityRedactor.redact()` 脱敏、（c）对最终分片字节同时重跑 `matches_sealed()` 与 `scan_for_leaks()`（任一命中立即中止）。
- **日志清理、`enabled: false`、保密优先与覆盖粒度**：确定性规则覆盖 JSONL 日志（Claude Code、Codex、Antigravity、Cursor JSONL 目录与通用 JSONL）、本地 Git 仓（需本机安装 `git`；`sources.json` 中 Git 仓的 `estimated_files` 表示提交数）、Markdown 评审结论与列表式问题笔记；覆盖守恒（`conservation_ok = 1`）按文件/提交粒度记账（单个已入库文件里若含格式损坏的 JSONL 行会被安全跳过而不中断整文件，但仍会先查 `sealed_patterns`）。若上游工具自动删除了单个旧日志文件，下次 `ingest` 会同步清掉对应派生事件（如需长期保留请先归档日志）；把某个源设为 `enabled: false` 只会跳过后续扫描、不会自动删除该源之前已入库的历史记录；若整个源目录暂时不可达、意外变空（如未挂载磁盘）或子目录遍历遇权限报错，则会保留已有历史记录并报错退出——但**新增 `sealed_patterns` 触发的保密清除永远优先**，即使对应源目录离线也会先清除库内命中条目。若你主动停用或清空了某个源并希望彻底清零其派生记录，直接删除本地 `issues.db`（及同目录 `-wal`/`-shm` 文件）后重跑 `ingest` 即可。加密桌面缓存与纯云端网页记录绝不破解，仅挂牌为不可读边界。

## 与 `honest-eval` 上下游配合

- **`history-issue-miner`（上游采矿与建库）**：把你电脑里真实发生过的翻车沉淀进唯一总库，导出脱敏、无剧透的 `blind_cases.json` + 隔离的 `answer_key.json`。
- **[`honest-eval`](https://github.com/noah-yeow/honest-eval)（下游防自欺验证）**：拿这些真实历史考题做隔离沙盒盲测、错题好稿成对 TPR/TNR 检验与突变实验，确认改动真有效再上线。

## 许可证

[MIT](LICENSE)
