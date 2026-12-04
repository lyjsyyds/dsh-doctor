# DSH Doctor

DeepSeek Harness 的体检 / 修复 / 换新 / 故障交接工具。Windows 桌面程序，图形界面 + 命令行双入口，纯 Python 标准库实现，不用装任何依赖。

用来解决四类事：

1. **自动检测** DSH 安装与其中插件是否健康
2. **换新** 插件版本
3. **修复** 能脚本修复的异常
4. **交接** 修不了的问题打包成结构化文件，直接喂给别的 agent

## 它能查出什么

| 组 | 检查内容 |
|---|---|
| 安装 | `DeepSeek Harness.exe` / `app.asar` 存在性与可解析性、版本、桌面版版本、运行时 node / pnpm 是否齐备 |
| Profile | `package.json` 结构、依赖表与启用列表一致、启用项是否装了、装了是否启用、锁文件是否记录每个依赖、`cordis.patch.yml` 结构、`node_modules` 孤儿目录 |
| 市场 | `.dsh-market/state.json` 损坏记录、`installTimes` 残留、`pending-updates.json` 卡住的更新 |
| 运行时 | 进程是否在跑、监听的端口与归属、安装/profile/数据目录可写性、磁盘余量 |
| 日志 | 市场日志 error、peer 依赖警告、重复安装报错、缺失模块 |

每条发现都带 **判据 + 证据 + 修复路径**，不报"可能有问题"这种空话。分四级：严重 / 异常 / 提示 / 信息。

## 快速开始

从 Release 下载 `DSHDoctor.exe` 所在目录，双击运行。

```
DSH Doctor\
  Body\
    DSHDoctor.exe           ← 双击，图形界面
    _internal\              ← 运行依赖，必须和 exe 同目录
    DSHDoctor-portable.exe  ← 单文件版，可单独拷走
  Data\                     ← 备份 / 报告 / 日志 / 设置，自动创建
```

程序按自身所在位置推算数据目录：放在 `...\X\Body\` 下时，数据写进 `...\X\Data\`。

## 图形界面

- **体检**：全量检查，结果按严重度排序，点条目看证据
- **修复选中 / 全部修复**：每条动作标注风险等级，执行前二次确认
- **插件更新**：查注册表最新版，勾选后升级
- **生成交接包**：给接手方的一整套文件
- **数据目录 / 设置**：备份在哪、注册表镜像换哪个

## 命令行

```
DSHDoctor.exe scan                    体检（有严重问题退出码 3）
DSHDoctor.exe scan --deep             追加 pnpm 依赖完整性检查（较慢）
DSHDoctor.exe fix --list              列出可执行动作
DSHDoctor.exe fix --all               自动修复全部可脚本修复项
DSHDoctor.exe fix --all --dry-run     只列不改
DSHDoctor.exe fix --action clear_broken --profile desktop
DSHDoctor.exe update                  查插件更新
DSHDoctor.exe update --apply          升级（先备份 package.json 与锁文件）
DSHDoctor.exe handoff                 生成故障交接包
DSHDoctor.exe diff                    对比最近一次备份
DSHDoctor.exe env                     打印探测到的路径
```

公共开关：`--profile NAME`（默认读 `DSH_PROFILE`，否则 `desktop`）、`--install PATH`、`--offline`、`--json`。

退出码：`0` 健康 / `2` 有异常 / `3` 有严重 / `4` 用法错。

## 故障交接包

`handoff` 产出一个目录加同名 zip，结构固定：

```
handoff-<时间>-<profile>/
  HANDOFF.md          给人/agent 看的正文：结论、环境、逐条明细、待人工决策
  diagnostics.json    机器可读：每条发现的 id/severity/证据/可用动作
  environment.txt     原始环境 dump
  tree.txt            安装与 profile 目录结构
  MANIFEST.json       所有附件的 sha256
  files/              package.json、cordis.patch.yml、market-state.json、
                      pending-updates.json、锁文件 importers 段、pnpm-workspace…
  logs/               市场日志与最近几次 pnpm 日志（截尾）
```

全部内容过脱敏：API key、token、`sk-`/`AKIA`/`LTAI` 前缀、JWT 都会被掩码；`.credentials.yaml`、`*secret*`、`*token*`、`.key`/`.pem` 这类文件直接不进包。

接手方（人或 agent）先看 `diagnostics.json` 里 `fix` 为 `null` 且 `manual` 非空的条目，那就是脚本修不了的部分。

## 安全边界

- 体检全程只读，不改任何文件
- 任何改动前先备份到 `Data\backups\<时间>-<动作>\`，含原文件与 manifest，可以 `diff` 回看
- 只碰 DSH 自己的 profile 与市场状态，不写注册表、不装服务、不留后台进程
- 卸载 = 删目录

## 设计要点

- **不靠 node 读 asar**：自己解析 ASAR 头（`8 + uint32@4` 为数据区起点），所以 DSH 跑不起来时也能体检
- **pnpm 直调**：官方 CLI 不让改 `desktop` profile，本工具用内置 `node + pnpm.cjs` 直接对这个 profile 执行 `--dir` 操作
- **锁文件解析按 importers 段**：pnpm v9 里 `link:` 依赖写成 `name:` 而非 `name@version`，按行解析能同时覆盖两种形态
- **无第三方依赖**：标准库 + tkinter，打包体积小，不怕环境坏

## 构建

```
pip install pyinstaller pillow
python -m PyInstaller --noconfirm --clean --onedir --console ^
  --name DSHDoctor --icon build/dshdoctor.ico ^
  --version-file build/version_info.txt --distpath build/verify launcher.py
```

`--onefile` 换成单文件版。控制台子系统 + 启动时 `hide_console_if_alone()`：双击不闪黑框，命令行与管道仍然能读输出。

细节见 [BUILD.md](BUILD.md)。

## 目录结构

```
dshdoctor/
  cli.py       命令行入口与输出渲染
  gui.py       tkinter 界面
  checks.py    全部检查项与 Context
  repair.py    修复动作注册表与执行器
  updates.py   注册表查询与升级
  handoff.py   交接包生成
  paths.py     安装/profile/数据目录探测
  runtime.py   进程与端口
  asar.py      ASAR 解析
  findings.py  发现项数据模型
  util.py      进程调用、脱敏、备份、版本比较
launcher.py    PyInstaller 入口
```

## 许可

MIT
