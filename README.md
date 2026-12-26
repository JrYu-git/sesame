# CampusNet · 校园网 Dr.COM 自动认证

<img src="assets/campusnet.png" width="72" align="right" alt="CampusNet icon">

Windows 上的校园网自动认证工具：图形控制台 + 命令行，**纯 Python 标准库**，不安装任何第三方依赖。

![图形控制台](docs/gui-dashboard.png)

## 特性

- **图形控制台**：tkinter 桌面应用，包含总览、网络探测、账号安全、定时任务、运行日志。
- **三态判定**：在线 / 被门户劫持 / 无网络；在线只记一行日志，不发登录请求。
- **登录后复测**：必须重新访问外网确认真正恢复，门户提示成功但外网不通仍算失败。
- **Dr.COM 表单**：`DDDDD` / `upass` / `0MKKey` / `R1` / `R2` / `R3` / `R6` / `para`，GBK 编码。
- **严格解析**：同时识别 `Dr.COMWebLoginID_2.htm` / `_3.htm`，并优先解析 HTML 注释标记，避免登录页 JS 双常量误判。
- **失败原因可见**：日志写出 `msga` 原文，例如 `msga 原文：userid error1`。
- **防试锁节流**：两次真实登录至少间隔 8 分钟，滚动 1 小时最多 4 次。
- **DPAPI 凭据**：密码用 Windows `CryptProtectData`（CurrentUser）加密，不进入配置文件/脚本/日志/命令行。
- **日志脱敏**：`upass`、`password`、`密码` 等字段统一替换为 `***`。
- **Windows 计划任务**：XML 注册，6 分钟重复 + 登录触发；重启后任务仍然存在。
- **账号不写死**：源码和配置模板中没有真实学号；首次启用时输入或编辑 `config.ini`。

## 快速开始

要求：Windows 10/11，Python 3.9+（官方安装包自带 tkinter）。

```powershell
cd campusnet-win

# 1. 打开图形控制台
#    直接双击根目录的：启动图形界面.cmd
#    或：
python run.py gui

# 2. 首次使用：在「账号与安全」录入账号和密码
#    配置里没有账号时，弹窗会要求输入，例如 学号@cmcc

# 3. 点击「立即巡检」；在线时只显示“在线，跳过”

# 4. 在「定时任务」点击「安装任务」
```

## 双击启动与桌面快捷方式

根目录提供三种入口：

| 入口 | 作用 |
| --- | --- |
| `启动图形界面.cmd` | **推荐**，双击打开图形控制台；优先调用 `pyw`，不闪命令行 |
| `launch_gui.cmd` | 英文名别名，等价于上面的脚本 |
| `创建桌面快捷方式.cmd` | 在桌面生成 `CampusNet.lnk`，以后双击桌面图标即可 |

桌面快捷方式直接指向真实的 `pythonw.exe`，工作目录为项目根目录，并使用
`assets/campusnet.ico` 自定义图标，因此不会弹出黑色控制台窗口。图标会按文件哈希
复制到 `%LOCALAPPDATA%\CampusNet\icons\` 后引用，避免 Explorer 缓存把旧图标钉住。

如果 Python 升级、项目目录移动，或者换了一台电脑，重新双击
`创建桌面快捷方式.cmd` 即可重建。也可以手动运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\create_shortcut.ps1
```

也可以只用命令行：

```powershell
python run.py probe          # 探测三态与真实门户
python run.py enroll         # 隐藏输入密码；没有账号时会提示输入
python run.py login --dry-run
python run.py login
python run.py install-task
```

## 界面

| 总览 | 账号与安全 |
| --- | --- |
| ![总览](docs/gui-dashboard.png) | ![账号](docs/gui-account.png) |

- **总览**：实时状态、门户地址、巡检周期、节流、凭据、任务状态、最近日志。
- **网络探测**：显示两个外网探测点、默认网关/DNS、真实 Dr.COM 门户及登录 POST 地址。
- **账号与安全**：DPAPI 凭据录入/删除、安全策略说明、登录请求预览。
- **定时任务**：安装/卸载任务，显示下次运行时间、上次结果。
- **运行日志**：深色日志视图，按 INFO/WARNING/ERROR 着色，可打开原始日志。

所有耗时操作（探测、巡检、安装任务）都在后台线程执行，界面不会冻结。

## 数据目录

默认 `%USERPROFILE%\.campusnet\`：

| 文件 | 用途 |
| --- | --- |
| `config.ini` | 账号、门户、周期、节流参数；**不含密码** |
| `campusnet.log` | UTF-8 按大小滚动日志（默认 1 MiB × 5） |
| `state.json` | 登录尝试时间、fallback 队列、最近状态 |
| `cred.bin` | `CN1` + DPAPI 密文；当前 Windows 用户才能解密 |
| `run.lock` | 防止巡检并发 |
| `scheduled-task.xml` | 安装时导出的任务 XML（无密码） |

首次创建目录时会尝试收紧 ACL：先授权并验证，再移除继承；**已存在目录不会被破坏性重写 ACL**。即使 ACL 无法收紧，`cred.bin` 仍由 DPAPI 按用户加密。

## 账号来源

`config.ini` 的 `[auth]` 可以为空：

```ini
[auth]
username =
fallback_username =
portal = http://10.200.253.5/
```

- 首次 `enroll` 或 GUI 录入时，会要求输入账号，并随密码一起 DPAPI 加密保存；
- 如果填写了 `username`，配置优先；
- 没有 suffix 的 fallback 会从 `学号@cmcc` 自动派生为 `学号`，但**必须等下一次 8 分钟节流窗口**才尝试，防止连续试锁。

`portal` 是示例地址，不同学校请先 `probe`，再改成探测到的真实地址。代码不会只照抄这个地址，而是按“配置 → 劫持 Location → 默认网关 → 已知地址”实际 GET 校验 `Server: DrcomServer1.0` / Dr.COM 标记。

## 判定逻辑

```text
generate_204 = 204 且无跳转        -> 在线
Apple = Success                    -> 在线
30x / 门户页面 / 非预期响应        -> 被门户劫持
两个外网探测均连接失败
  且门户也不可达                   -> 无网络（禁止登录）
  但门户可达                       -> 被门户劫持（未认证）
```

- **在线**：只写 `在线，跳过`，无登录 POST。
- **无网络**：写 `无网络连接，跳过登录（不尝试认证）`。
- **被劫持**：发现门户 → 节流检查 → DPAPI 取密码 → POST → **外网复测**。
- **失败**：`msga` 原文、HTTP 状态、标记来源、最终地址、响应大小、耗时全部写日志。
- **登录页歧义**：登录页 JS 同时声明成功/失败常量，解析器优先看 HTML 注释，其次最终 URL，最后标记数量；有 `msga` 一律按失败。

## 节流

- 任意两次真实登录 POST 至少间隔 **8 分钟**；
- 滚动 1 小时最多 **4 次**；
- `--dry-run` / GUI 预览不计数；
- 节流命中返回 0（预期行为，不算任务失败），只记一行日志。

默认周期 6 分钟，可在 `config.ini` 修改；改周期后重新运行 `install-task` 更新触发器。

## Windows 计划任务

生成的任务 XML 包含：

- `CalendarTrigger`：每 `PT6M`（或配置值）重复；
- `LogonTrigger`：当前用户登录后立即跑一次；
- `InteractiveToken` + `LeastPrivilege`：不保存 Windows 密码，只在当前登录会话运行；
- `StartWhenAvailable`：错过触发后补跑；
- `MultipleInstancesPolicy=IgnoreNew` + 程序内 `run.lock`：双重防并发；
- 电池模式不阻止启动，执行上限 10 分钟；
- 任务注册在系统任务库，重启后仍存在。

```powershell
python run.py install-task
python run.py uninstall-task
python run.py task-status
```

`uninstall-task` 只删任务，不删凭据/日志；清除凭据用 `python run.py forget`。

## 安全

- 密码只通过隐藏输入/GUI 掩码框进入 `CredentialStore`，立即 DPAPI 加密；
- `Credential` 的 `repr` 排除密码；日志 formatter 对最终字符串再脱敏；
- 不在源码、README、任务 XML、命令行中出现真实账号/密码；
- 测试密码每次运行时随机生成；
- `cred.bin` 密文只有当前 Windows 用户可以解密。

## 自测

```text
python -m unittest discover -s tests -v
```

覆盖 18 项：登录成功/失败页、登录页双常量、`msga` 转义、GBK 表单顺序、DPAPI 往返、日志脱敏、8 分钟/4 次节流、空配置从凭据派生账号、302 劫持 → 登录成功 → 204 复测 → 在线跳过、失败后 fallback 排队、任务 XML 语义。

本地模拟使用临时 HTTP 服务，不访问真实校园门户。

## 目录结构

```text
run.py                  CLI 入口
启动图形界面.cmd        推荐的双击启动入口
launch_gui.cmd          英文名别名
创建桌面快捷方式.cmd    生成桌面 CampusNet.lnk
create_shortcut.ps1     快捷方式创建逻辑（可重建）
assets/                 应用图标（SVG / PNG / ICO）及许可说明
campusnet/
  gui.py                tkinter 图形控制台
  config.py             配置读写
  netcheck.py           三态探测 / 门户发现
  auth.py               Dr.COM 表单、POST、响应解析
  security.py           DPAPI + ACL
  state.py              节流状态 + 单实例锁
  service.py            巡检/登录策略
  logging_setup.py      滚动日志 + 脱敏
  notify.py             Toast / msg
  tasks.py              任务计划程序 XML / schtasks
  cli.py                命令行
tests/test_campusnet.py 标准库自测
docs/                   GUI 截图
install_task.ps1/.cmd   安装任务
uninstall_task.ps1/.cmd 卸载任务
```

## 图标

应用图标为倾斜网格地球仪 + 右下鲸尾。鲸尾轮廓改编自
[Game Icons](https://game-icons.net/) 的 **Whale Tail**（经
[proIcons](https://proicons.com/icon/301714/)，CC BY 3.0），已做裁剪、配色和合成；
地球、背景和其余部分为原创。完整说明见 [assets/README.md](assets/README.md)。

## 已知边界

- 计划任务使用 `InteractiveToken`，仅在当前用户登录后运行；不处理“无人登录也要认证”的场景。
- 若学校门户字段/成功标记不同，需要改 `auth.py` 的表单和 `netcheck.py` 的探测地址。
- GUI 依赖 tkinter；精简版 Python 若未安装 tkinter，仍可使用 CLI。
- 本项目不会绕过校园网计费/认证策略，仅用于自动完成本人账号的正常认证。
