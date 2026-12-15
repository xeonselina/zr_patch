# ZR C 2.00 模拟器（`zr-qemu`）、Fenestra 绑定与里程碑 1（版本显示 Patch）盘点

> 日期：2026-12-15 ｜ 只读盘点，未修改 `../zr-qemu` 或 `../fenestra-upstream` 任何文件。

---

## 1. `../zr-qemu` 上游状态与无固件回归实测

- **本地提交**：`a188b3726b91eab6ae7ea217d0550f62887d10cf`
- **远端 `origin/main`**：`a188b3726b91eab6ae7ea217d0550f62887d10cf`（**已完全同步，落后 0 个提交**；修正了旧交接包中“本地落后于 2026-10-23 上游”的过时判断）。
- **无固件测试基线**：`docker/zr-qemu.sh test` 实测通过（**33/33 tests OK in 0.245s**，Docker 镜像 `zr-qemu-dev:ubuntu24.04` 正常）。
- **C 源码层零硬编码地址**：`qemu/nikon-zr-lab.c` 仅 28 行，直接继承 `nikon-z9-lab` 硬件模型，未写死任何 ZR C 1.11 函数地址。这意味着迁到 C 2.00 早期启动阶段**无需重编 QEMU C 二进制**，只需适配 Python 侧的符号/断点表。

### `../zr-qemu/tools/zr/` 中需要按 C 2.00 重测的主要地址组

| 脚本 / 配置 | 用途 | C 1.11 锚点 | C 2.00 迁移方式（拿到完整 `MAIN.bin` 后） |
| --- | --- | --- | --- |
| `tools/zr/probe.py`、`probe_zr_boot.py` | 镜像尺寸与 SHA-256 门禁 | `MAIN_BYTES=88157349`、`ENTRY=0x40160000` | 改为 `89067221` 与 C 2.00 `MAIN.bin` SHA-256 |
| `tools/zr/zr_data_registry.py` | 相机标量参数表（4,400+ 属性） | C 1.11 getter `0x41205a4c`（C 1.10 为 `0x41205a64`） | 用宽地址 `mov/movk` 模板 + 10 项 reader 表特征自动定位 |
| `tools/zr/zr_mcu_bindings.py` | MCU/GPIO/串口 ISR 与电源/镜头回调 | 16 个地址（`0x40e14fc8..0x4137d340`）+ `serial_objects=0xa02808780` | Ghidra 按字符串/寄存器访问交叉定位（早期 boot 仅需电源/串口基础组） |
| `tools/zr/zr_ui_language_input.py` | 菜单语言初始化与设置 | `INIT=0x403fd95c`、`SETTER=0x4033a034` 及描述符表 | 仅 UI 交互测试需要 |
| `tools/zr/zr_video_callbacks.py`、`profiles/*.json` | 录屏管线与视频回调 | `0x40f72f2c` 等百余录屏断点 | 里程碑 1 不需要，视频扩展阶段再迁 |

> 边界提醒：无固件测试通过证明模拟器宿主与虚拟外设契约正常，**不代表 C 2.00 已启动**；完整拍摄/菜单画面测试仍依赖外部私有 `--resources` 捕获。

---

## 2. Fenestra `zr-c110` 81 项原生绑定在 ZR C 2.00 的现状

对照 `../fenestra-upstream/host/platform_profiles.py` 中 `zr-c110` 的 **81 个原生函数绑定**，经基址校准（`zr200_mainos_full_v2.bin` 起点对应加载虚拟地址 `0x40160040`，即 `mrs x0, mpidr_el1`）：

- **44 / 81 已在原 C 1.10 地址处逐 16 字节吻合 Z9 5.33（且在 ZR C 2.00 v2 为 `confirmed`）**：
  - 全部位于底层内核段 `0x4016C9C4..0x40187B18`：
    - Task：`rtos.task.create` (`0x4018507c`), `resume` (`0x401855f8`), `delay` (`0x40187b18`)
    - MMU（13 项）：`rtos.mmu.map` (`0x4016eb68`) 至 `rtos.mmu.context.protect` (`0x401731c0`)
    - IRQ（8 项）：`rtos.irq.disable` (`0x4016c9c4`)、`pending.*`、`affinity.*`、`priority.set`、`trigger.set`
    - Mutex / Semaphore / Spinlock / Event（20 项）：`rtos.mutex.create/delete`、`rtos.semaphore.*`、`rtos.spinlock.*`、`rtos.event.*`、`rtos.context.is-irq`
- **15 / 81 在原地址处已被 v2 `confirmed` 覆盖但前 16 字节与 Z9 5.33 有细微差异**：`rtos.irq.enable/register/unregister/status/limit/priority-levels/priority.get/trigger.get`、`rtos.mmu.invalidate`、`rtos.mutex.lock/unlock/try-lock/lock-timeout`、`native.string.length`。拿到完整 `MAIN.bin` 后核对入口即可。
- **22 / 81 当前未被 v2 覆盖（高地址应用层，因 C 2.00 增长 +909 KB 必然平移）**：
  - `camera.card.*`（9 项，原 `0x402e883c..0x402e90b8`）
  - `camera.menu.*` 与 `camera.ui.*`（11 项，原 `0x4032a490..0x406457dc`）
  - `rtos.memory.allocate/release`（2 项，原 `0x40f41084..0x40f410c4`）
  - 以及 6 张数据表（`camera.ui.editor.template`、`rtos.irq.controller`、`rtos.mmu.context`、`camera.menu.page-roots`、`camera.locale.font-root`、`camera.video.correction.records`）与 `UI_CONDITION_ABI` 窗口。

> 所有上述 ZR C 2.00 匹配目前均来自部分共识窗口，保持 `hypothesis`，待完整 `MAIN.bin` 通过 CRC16 后再升级为 `static_verified`。

---

## 3. 里程碑 1 蓝图：最小无害 Patch（菜单“固件版本”显示字符）

你的第一个具体目标确定为**最小无害 Patch**（如把相机菜单“固件版本”页里的 `C 2.00` 显示为 `C 2.00 P`）。

参考本机 `../nikon-firmware-tools/firmware decode/z-series/analysis/z8_ui_version/REPORT.md` 与我们刚才在 `donors/z8_0312_eg.bi`（Z8 C 3.12）的复核实测：

### Z8 C 3.12 实测锚点（EXPEED 7 标准结构）

```asm
; Z8 C 3.12 C-version getter @ VA 0x405ab43c (file off 0x44b43c)
405ab43c: stp  x19, x30, [sp, #-0x10]!
405ab440: mov  x8, #0xf6f4
405ab444: movk x8, #0x42b2, lsl #16   ; "C\0" 标签地址
405ab450: mov  x19, x0                ; 保存 10 字节版本输出缓冲区
405ab454: mov  w2, #3
405ab458: mov  x0, x1
405ab45c: mov  x1, x8
405ab460: bl   #0x4127afd8            ; 拷贝 "C\0" 到 label buffer
405ab464: mov  w0, #0xd               ; version kind = 13 (C firmware)
405ab468: mov  w2, #0xa               ; capacity = 10 bytes
405ab46c: mov  x1, x19
405ab470: ldp  x19, x30, [sp], #0x10
405ab474: b    #0x403eddcc            ; <--- 唯一 Hook 点（尾调用）
```

### 为什么选这个点作为里程碑 1 最安全？
1. **只改菜单临时显示缓冲区**（10 字节局部栈缓冲），**不碰**全局系统版本串 `Ver.02.00.i0`、不碰 PTP 设备身份、不碰升级比较逻辑、不破坏 `w0` 返回码与被调用者保存寄存器（`x19–x29/SP`）。
2. **补丁体积极小**：仅需在 `b <stock_version>` 处替换 1 条 4 字节跳转指令 + 放一段 **36 字节（9 条指令）** 的 trampoline，把 `"2.00 P\0\0"` 写入 `[x19]` 后返回。
3. **拿到 ZR C 2.00 完整 `MAIN.bin` 后的秒级定位特征**：
   - 扫描连续指令对 `mov w0, #0xd` + `mov w2, #0xa`（或 `mov w2, #3` 后接 `bl` 再接 `mov w0, #0xd; mov w2, #0xa; mov x1, x19; ldp x19, x30, [sp], #0x10; b <target>`），即可在 1 秒内精确定位 ZR C 2.00 的 C-version getter 与尾调用地址！
   - 紧接着可以用 Unicorn 离线模拟该函数（参照 `reverse_z8_ui_version.py`），在真机或 QEMU 之前 100% 证明栈平衡、寄存器不变、缓冲区无越界。

---

## 4. 本机编译与逆向环境体检结果（2026-12-15）

| 工具 | 状态 | 路径 / 备注 |
| --- | --- | --- |
| Python `.venv` | ✅ 就绪 | Python 3.11.12，`capstone==5.0.9`、`cryptography==46.0.7`、`jsonschema==4.26.0`、`numpy==1.26.4`、`pytest==9.2.0`、`pyusb==1.3.1`、`unicorn==2.1.4` |
| Ghidra 12.1.4 + REA MCP | ✅ 就绪 | `/Users/jimmypan/tools/ghidra_12.1.4_PUBLIC/support/analyzeHeadless`，原生 macOS ARM64 `decompile` 与 JDK 21 均通过健康检查 |
| Colima + Docker + `zr-qemu` | ✅ 就绪 | `zr-qemu-dev:ubuntu24.04` 正常，33/33 无固件回归通过；容器内含 `aarch64-linux-gnu-gcc` |
| Apple Clang + DTC | ✅ 就绪 | Apple Clang 21.0.0、DTC 1.8.1 |
| **Homebrew LLVM + LLD + libusb** | ✅ **就绪** | `/opt/homebrew/opt/llvm/bin/clang`（23.1.7）、`/opt/homebrew/opt/lld/bin/ld.lld`（23.1.7）、`/opt/homebrew/opt/llvm/bin/llvm-objcopy`、`libusb 1.0.30` |
| **`../zr-opengate` 本地只读镜像** | ✅ **就绪** | `/Users/jimmypan/git_repo/zr-opengate`（`fordevelopment6386-star/zr-opengate@f80ad885`，含完整 `docs/` 与 `research_notes/`） |
