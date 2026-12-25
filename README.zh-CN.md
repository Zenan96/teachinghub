# TeachingHub

**本地优先、离线可用的通用教师备课工作台与安全隔离课堂投屏中心**

[English](README.md) | [简体中文](README.zh-CN.md)

TeachingHub 是一款轻量、零云端依赖的跨平台本地教学工作台，面向 K-12、国际课程、高校教师与独立教育者：统一管理任意多门课程课表、本地瞬时全文检索 PDF / DOCX / XLSX / Markdown / TeX 资料、以纯本地 JSON 追踪备印状态与课次反馈，并在严格隔离的浏览器舞台中安全投屏课件、支持受信黑屏遮挡与经显式授权的学生讲义。

> **洁净室软件仓库与精选原创演示库声明**：本仓库开源通用本地教学工作台软件产品，并附带一套经作者明确授权、版权清晰的小体量原创教学演示样例（`examples/demo-workspace/`，含微积分与物理精选脱敏样例及合成课表/台账）。全部非源码资产均登记于 [assets/ASSET_PROVENANCE_MANIFEST.json](assets/ASSET_PROVENANCE_MANIFEST.json)，严格零学生记录、零真实校内排课与个人身份信息、零第三方版权教材/题库、零云端服务依赖。

![TeachingHub 中文教师控制台（演示数据）](docs/assets/demo-console-zh.png)

## 5 秒快速体验

仅需 **Python 3.9+**，核心运行**零强制第三方依赖**。

```bash
git clone https://github.com/Zenan96/teachinghub.git
cd teachinghub
python3 -m teachinghub serve --demo
```

浏览器打开 `http://127.0.0.1:8787/` 即可体验完整教师控制台，访问 `/projection` 可体验隔离课堂投屏外壳。`--demo` 启动时会将 `examples/demo-workspace/` 复制到独立临时目录运行，绝不回写或污染仓库源码树。

如需安装为 `teachinghub` 命令行工具：

```bash
pip install .
# 可选：安装 MIT/BSD 纯 Python PDF 文本提取后端（推荐）
pip install ".[pdf]"
```

## 核心特性

- **暖纸风格多课程教学日历与备课台（`/`）**：由声明式 `teachinghub.json` 驱动，支持任意 N 门课程的周/日视图、CSV / JSON / XLSX 课表适配器、节假日横幅、高对比小测/考试卡片、单行粘性 14 天备课与 QA 状态条，以及绑定课次内容指纹的反馈台账（`open`、`addressed`、`declined`，调课重建后历史记录严格只读保留）。
- **中英双语瞬时全文检索、最近发布、合册与资料库**：本地构建 PDF、DOCX、XLSX、Markdown、TeX 全文与元数据索引，支持单元号容错匹配、保守三态受众过滤（`student`、`teacher`、`unknown`）、先按日期再按单元/目录分组折叠的 14/30/90 天或自定义区间最近发布视图，以及安全 `#file-inspector` 内联预览（PDF 与 `text/plain` 文本/Markdown 笔记），本机 `/api/open` 与 `/api/reveal` 默认关闭。
- **纯本地 JSON 运营存储与同代原子快照**：反馈、备印台账与追加审计日志均落盘为纯本地文件，遇到损坏台账严格返回 `409 Conflict` 拒写并保留原字节；`index.json` 与 `search_index.json` 通过单一 `SNAPSHOT_HEAD.json` 同代原子切换，杜绝日历与全文检索跨代错配。
- **隔离课堂投屏封面、受信黑屏遮挡与独立学生讲义授权（`/projection`）**：
  - 双栏暖纸风格投屏封面页，提供课程切换栏、就绪状态徽标、核心页路标、真实文档交付核验（`POST /api/projection/session/status`）以及不放宽 iframe 隔离的受信父壳全视口黑屏遮挡（`B` / `Esc` / HUD 按钮）。
  - Web 投屏外壳快捷键：`F` 全屏 · `↵` 开始/继续 · `↑ ↓` 切换课次 · `H` 返回目录 · `B` 黑屏遮挡 · `Esc` 退出。
  - 默认 `projection.static_only: true`（服务端净化静态渲染，禁止脚本执行）。显式开启活动课件时，课件运行于独立只读、无 `/api/*` 接口的舞台来源，按窗口会话签发一次性不透明租约路径（`/s/<lease_token>/...`），叠加父页 `frame-src` 白名单、舞台离线 CSP 与无 `allow-same-origin` 的 `<iframe sandbox="allow-scripts">`。
  - 学生讲义展示强制要求教师在 `.teachinghub/student_projection_grants.json` 显式授权，并在签发与展示时双重核验文件 SHA-256、真实文档元数据（PDF `/Info` + XMP、OOXML `docProps`、Markdown/TeX frontmatter 与注释头）以及调课内容指纹防漂移（`STALE_SLOT_CONTENT_DRIFT`）。

![TeachingHub 隔离课堂投屏封面页（演示数据）](docs/assets/demo-projection-cover.png)

![TeachingHub 隔离课堂投屏舞台（演示数据）](docs/assets/demo-projection-stage.png)

### Web 投屏与规划中 macOS 原生封装（`v0.2`）能力边界

跨平台 `v0.1.x` 浏览器版如实降级依赖操作系统的 AppKit 原生能力，不承诺与原生窗口等价：

| 能力项 | `v0.1.x` 跨平台 Web 外壳 | 规划中 `v0.2` macOS 原生封装 |
|---|---|---|
| 外接显示器枚举与指定投送 | 手动拖至目标屏后按 `F` 全屏提示 | `NSScreen` 外接屏选择器 |
| 独立全屏空间 | 标准 Web Fullscreen API（`F`） | macOS 原生独立 Space 全屏 |
| 侧边学生讲义窗口 | 经授权核验的 `/api/projection/handout` 在浏览器 PDF 标签打开 | 原生侧边 `PDFKit` 讲义窗 |
| 文件管理器定位 | 默认只读 `#folder-popover`（须显式配置 `server.allow_local_file_actions: true` 才启用） | 原生 Finder 定位 |
| 课件执行隔离 | 独立只读舞台来源 + 不透明租约 + `<iframe sandbox>` + 离线 CSP + 受信父壳黑屏（`B`） | `WKContentWorld` 隔离，复用同一 `projection_grants.py` 契约 |

## 常用 CLI 工作流

```bash
# 1. 初始化全新空白工作区（自动创建 courses/COURSE1/worksheets/ 与 schedules/course1.csv）
python3 -m teachinghub init --workspace ./my-workspace --name "我的教学工作区" --locale zh-CN

# 2. 将第一份学生版讲义放入初始化生成的课程目录，再构建同代原子索引与全文检索快照
cp ./L01_Student.pdf ./my-workspace/courses/COURSE1/worksheets/L01_Student.pdf
python3 -m teachinghub build --workspace ./my-workspace

# 3. 启动严格回环 Web 控制台与隔离投屏舞台
python3 -m teachinghub serve --workspace ./my-workspace

# 4. 运行内置离线一致性 QA（默认绝不自动执行工作区声明的外部脚本）
python3 -m teachinghub qa --workspace ./my-workspace

# 5. 显式签发、校验或吊销单节课的学生讲义投屏授权
python3 -m teachinghub projection grant \
  --workspace ./my-workspace \
  --course COURSE1 \
  --lesson COURSE1-L01 \
  --file courses/COURSE1/worksheets/L01_Student.pdf
python3 -m teachinghub projection check --workspace ./my-workspace
python3 -m teachinghub projection revoke \
  --workspace ./my-workspace --course COURSE1 --lesson COURSE1-L01

# 6. 检查 Python 环境、PDF 后端与快照完整性
python3 -m teachinghub doctor --workspace ./my-workspace
```

## 可选 PDF 提取后端与开源许可分层

TeachingHub 核心代码及零依赖标准库运行栈采用 **MIT 许可证**（详见 [LICENSE](LICENSE)）。打包发行件（`teachinghub-*.whl` 与 `.tar.gz` 源码包）声明 `MIT AND OFL-1.1`，并离线完整内置 [LICENSE](LICENSE)、[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 与 [LICENSES/OFL-1.1.txt](LICENSES/OFL-1.1.txt)，覆盖离线演示课件中嵌入的 KaTeX CSS（MIT）及 KaTeX WOFF2 字体（SIL OFL-1.1）。

PDF 文本提取支持可插拔后端（`--pdf-backend auto|pypdf|pdfminer|stdlib|pymupdf`）：

| 后端 | 安装方式 | 上游许可证 | 说明 |
|---|---|---|---|
| `pypdf` | `pip install ".[pdf]"` | BSD-3-Clause | 推荐优先安装，`auto` 模式自动优先选用 |
| `pdfminer.six` | `pip install ".[pdf-alt]"` | MIT | 纯 Python MIT 替代方案 |
| `stdlib` | 内置 | Python PSF / MIT | 零第三方依赖兜底，支持未压缩与 FlateDecode PDF |
| `pymupdf` | 用户自行安装（`fitz`） | AGPL-3.0 / 商业双许可 | **绝不捆绑**在 TeachingHub MIT 分发包中，仅作可选第三方后端 |

## 版本范围与路线图

- **v0.1.1（当前版本）**：加固跨进程台账与审计锁、舞台实时配置单读校验、投屏开关变更重启提示、按时段感知的投屏指针、最近发布折叠范围、快照清理重试、弹窗焦点陷阱，以及 Ubuntu/跨平台 Chrome CDP E2E 启动就绪与诊断。
- **v0.1.0**：首个公开版本，包含跨平台本地双语 Web 控制台（`zh-CN` / `en`）、双栏投屏封面与双来源隔离 Web 投屏舞台（含受信黑屏遮挡 `B`）、独立学生讲义授权与元数据校验、CSV/JSON/XLSX 课表适配器、同代原子快照、离线 QA 与 fail-closed 泄漏/资产溯源审计门禁。
- **v0.2（后续规划）**：可选 macOS 原生双屏投屏封装，复用同一套 `projection_grants.py` 授权契约。
- **明确不做（Non-Goals）**：不做云端托管、多用户 SaaS 同步、不随仓捆绑校内排课/学生隐私或第三方版权课程内容，亦不自动执行工作区配置中声明的任何外部脚本。

## 进阶文档

- [工作区配置与课表适配器指南](docs/CONFIGURATION.md)
- [隔离课堂投屏与学生讲义授权契约](docs/PROJECTION.md)
- [安全架构与威胁模型](docs/SECURITY.md)
- [安全策略与漏洞报告流程](SECURITY.md)
- [贡献指南与资产正向登记规范](CONTRIBUTING.md)
- [第三方开源组件与字体声明（KaTeX MIT / OFL-1.1）](THIRD_PARTY_NOTICES.md)
- [SIL Open Font License 1.1 正文（KaTeX 字体）](LICENSES/OFL-1.1.txt)
- [开源许可证（MIT）](LICENSE)
