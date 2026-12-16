# ScornSafe — Scorn 单机辅助（锁血 + 无限弹药）

一个给 **Scorn（蔑视）单机模式** 用的小工具，方便想体验氛围、探索地图但打不过怪的玩家。  
它只修改游戏运行时的内存，不修改游戏文件，不包含游戏本体，不联网、不收集数据。

## 功能

- **锁血**：生命值和生命上限持续保持为 9999，怪物基本打不死你。
- **无限弹药**：
  - 手里的备弹持续补满并锁定（手枪 / 霰弹枪）。
  - 当前武器枪膛里的子弹持续补满（手枪 / 霰弹枪 / 榴弹发射器都会按容量自动计算）。
  - 切换武器后会自动重新识别。

## 适用环境

- 游戏：**Scorn（蔑视）PC 版**
- 测试版本：**Steam v1.2.2.0（Build 11514315）**
- 系统：Windows 10 / 11 **64 位**
- 其他平台（GOG / Epic / Xbox Game Pass）或其他游戏版本不保证生效。

## 使用方法

1. 启动 Scorn，进入存档，看到游戏画面。
2. 双击 `ScornSafe.exe`。
   - 不需要管理员权限、不需要联网、不需要登录。
   - 没有窗口，会在后台自动等待 Scorn 进程并接入。
3. 之后生命和弹药会自动生效。切换武器不需要额外操作。
4. **每次重新打开游戏后，都要再运行一次 `ScornSafe.exe`。**
5. 想停止修改：在任务管理器里结束 `ScornSafe.exe`。
   - 关闭程序后，当前游戏里已经改到 9999 的生命上限不会自动变回去；重新开游戏或读旧存档即可恢复。
   - 关闭游戏后程序会自动退出。

## 常见问题

**Windows 提示“已保护你的电脑 / 未知发布者 / 风险程序”**  
程序没有购买数字签名证书，且会读写另一个进程的内存，Windows SmartScreen 或杀毒软件可能误报。确认文件来源可信后，选择“更多信息 → 仍要运行”或“允许”即可。

**双击后没反应 / 没有生效**  
程序在后台运行，不会弹窗。请确认：
- 游戏已经启动并进入存档；
- 游戏是 Steam v1.2.2.0 的 64 位版本；
- 上一个 `ScornSafe.exe` 没有残留（任务管理器里结束后再运行）。

如果还是不生效，请把同目录下的 `ScornSafe.log` 和游戏版本/平台发出来，方便排查。

**会影响多人联机或封号吗？**  
Scorn 是纯单机游戏，没有多人模式和反作弊，不存在封号问题。请不要把它用于任何联机环境。

**会修改存档或游戏文件吗？**  
不会写游戏文件，只改运行中的内存。不过如果游戏版本更新，或你在修改状态下保存，行为可能变化；不放心的话先备份存档。

## 源码与构建

源码在 `ScornSafe.cs`。它使用 Windows 自带的 .NET Framework 4.x 即可编译，例如：

```bat
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /platform:x64 /optimize+ /target:exe /out:ScornSafe.exe ScornSafe.cs
```

程序没有外部依赖，不联网，不安装服务，不写注册表。

## 反馈

遇到问题时，请提供：

- 游戏平台与版本号（例如 Steam v1.2.2.0 / Build 11514315，或 GOG / Epic / Game Pass）
- Windows 版本
- `ScornSafe.log` 内容

## English summary

A small single-player helper for **Scorn** on PC: it keeps the player's health at 9999 and refills ammo continuously (both reserve and loaded chamber), by editing the running game's memory only. No network, no admin, no login, no game files included. Tested on the **Steam v1.2.2.0 (Build 11514315)** 64-bit build; other platforms/versions are not guaranteed. Start the game and load a save first, then run `ScornSafe.exe`. Unsigned executable: SmartScreen/antivirus may warn; source is provided for transparency.
