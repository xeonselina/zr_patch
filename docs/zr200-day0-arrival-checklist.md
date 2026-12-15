# Nikon ZR C 2.00 真机到货 Day-0 操作与安全检查单

> 日期：2026-12-15  
> 参考公开资料：[fordevelopment6386-star/zr-opengate](https://github.com/fordevelopment6386-star/zr-opengate)（注：原 `alperkaganavci/zr-opengate` 于 2026-12-15 返回 HTTP 404，上述公开镜像包含完整 `docs/GETTING-STARTED.md` 与 `docs/key-recovery-r5.md`；均不含密钥文件与固件）。

---

## 0. 开箱前 5 条安全铁律

1. **绝不刷写（No Flash）**：Day-0 全程仅执行**只读内存读取**，绝不在相机上点击 `Update (from memory card)`，绝不写入任何未审计的修改版固件。
2. **固件版本严格锁定在 C 2.00**：
   - 若新机低于 C 2.00（如 C 1.01 / 1.10 / 1.11），用本地已校验 SHA-256（`3a0fc6a5d1de5db10075e12e9754a83717fb63457897d5c6d1f9a74db4612c50`）的官方 `ZR__0200.bin` 按尼康官方流程升级至 **C 2.00**。
   - **未来尼康若发布 C 2.01 / C 3.00，未核实前切勿升级**（可能关闭 USB 服务模式或轮换密钥）。
3. **关闭 macOS 抢占 USB 的系统进程**：插线前退出 Apple **照片（Photos）**、**图像捕捉（Image Capture）**、**Nikon NX Tether / Transfer** 等会抢占 PTP/MTP 接口的应用。
4. **严格执行人工审批门控**：任何与相机通信的命令（即便是只读命令）都先核对目标总线地址、长度和只读模式再放行。
5. **私有材料绝不入 Git、绝不外发**：捕获的 `.bin` 内存转储、48 字节密钥文件、8 字节 suffix 文件和 `.local/stock/body.dec` / `MAIN.bin` 仅保存于本机已忽略路径（`.local/`），严禁在聊天或日志中明文打印密钥字节。

---

## 1. 硬件与宿主机准备清单

- [ ] **Nikon ZR**（确认菜单显示 `C 2.00`，电量 ≥ 50%，相机置于**拍照模式 Photo mode**）
- [ ] **可靠的数据型 USB-C 线**（确认非纯充电线）+ 一张格式化好的 **CFexpress / microSD 卡**（用于存放官方未修改 `ZR__0200.bin`）
- [ ] **Mac（Apple Silicon）宿主机准备**：
  - 如需运行 USB 只读脚本：安装 `libusb`（`brew install libusb`）及独立 venv 中的 `pyusb`、`cryptography`、`capstone`、`unicorn`；
  - 如需后续编译 ARM64 汇编 trampoline 或 Fenestra `.wlm` 模块：安装 Homebrew LLVM（`brew install llvm`）并将 `/opt/homebrew/opt/llvm/bin` 加入 `PATH`。
- [ ] **核对原厂固件包身份**（放在本仓库根目录，只读）：
  ```sh
  stat -f '%z' ZR__0200.bin && shasum -a 256 ZR__0200.bin
  # 期望：118069856
  # 期望：3a0fc6a5d1de5db10075e12e9754a83717fb63457897d5c6d1f9a74db4612c50
  ```

---

## 2. 只读提取 48 字节包密钥（流程摘要）

依据公开记录 `docs/key-recovery-r5.md`（2026-11-29 实证，零写入、不刷机）：

1. **准备存储卡**：将校验通过的官方原版 `ZR__0200.bin` 拷贝到存储卡**根目录**（仅此一份）。
2. **宿主机先就绪待命**：启动只读捕获脚本并等待（不主动发包），确认 Photos / Image Capture 已关闭。
3. **触发相机加载密钥（不执行升级！）**：
   - 关闭相机、拔掉 USB 线、插入含官方 `ZR__0200.bin` 的存储卡、开机；
   - 打开 **设定菜单（Setup）→ 固件版本（Firmware version）**（页面会显示 `C 2.00`、`Done`、`Update (from memory card)` 等选项）；
   - **不要选择 Update！** 直接插上 USB 数据线。
   - 预期现象：ZR 检测到 USB 后会自动退回实时取景（Live View），但 32 字节 AES-256 密钥仍会短暂驻留在共享内存区（`0xe15c00000` 起 16 MiB，实证位置 `+0x349e00` 即 `0xe15f49e00`）。
4. **执行单次只读内存读取（`0xF032`）**：读取共享内存 16 MiB（分 8 段 × 2 MiB，约 33 秒）保存到本机忽略目录 `.local/captures/`。**拔掉 USB 线、关闭相机，后续全部操作脱离真机在电脑离线完成。**
5. **离线搜索 48 字节 key+IV**：
   - 注意 ZR 上 counter block 不一定紧邻 32 字节 key，使用仅搜 key 的 `scankey` 模式对照已知密钥流块反推连续大端 counter（`be128`），导出 48 字节本地文件至 `.local/stock/zr_aes_key_iv.bin`（权限 `0600`）。
   - 用已知公开指纹前缀核对（切勿打印明文）：
     - `key`（前 32B）SHA-256 前缀 `7d85432d...` / 尾 `...9804`
     - `iv`（后 16B）SHA-256 前缀 `f1a2ef70...` / 尾 `...5259`

---

## 3. Day-0 本仓库 10 分钟一键解包与全量验收

拿到 `.local/stock/zr_aes_key_iv.bin`（48 字节）后，在 `/Users/jimmypan/git_repo/zr_patch` 根目录依次执行：

```sh
# 1) 离线解密 + 16B 对齐目录校验 + 5 分区与整包 CRC16 + 无改动原包逐字节往返自检
#    + 内存内暴力验证 ZR 8B digest suffix + 独占导出 .local/stock/body.dec
.venv/bin/python tools/zr200_day0_unpack.py \
  --key-file .local/stock/zr_aes_key_iv.bin \
  --solve-suffix-seed 138c3f279ade6b59 \
  --write-body
```

命令通过后会输出 `body_sha256` 以及下述 4 条收口命令，直接顺序执行：

```sh
# 2) 用本仓库独立校验器复核完整目录、全部模块 CRC16 与整包 CRC16
.venv/bin/python patch.py --check --decoded-body-sha256 "$BODY_SHA256"

# 3) 独占导出 .local/stock/MAIN.bi 与 .local/stock/MAIN.bin（0600 权限）
.venv/bin/python patch.py --extract-main --decoded-body-sha256 "$BODY_SHA256"

# 4) 写入经校验的完整 MAIN 扫描结果并执行 --require-main 全量门禁
.venv/bin/python tools/scan_base.py --write --require-main --decoded-body-sha256 "$BODY_SHA256"
.venv/bin/python tools/gate.py --require-main --stage-b --stage-b-oss --stage-b-dtb --stage-b-v2 --qemu
```

---

## 4. 里程碑 1（菜单版本显示 Patch）验证阶梯

解锁完整 `.local/stock/MAIN.bin`（89,067,221 B）后，按“由低风险到高风险”逐级推进：

1. **静态定位（1 分钟）**：在 `MAIN.bin` 中按 `mov w0, #0xd; mov w2, #0xa; ...; b <target>` 定位 ZR C 2.00 的 C-version getter 与尾调用地址（蓝图见 `docs/zr200-qemu-fenestra-inventory.md` 第 3 节）。
2. **Unicorn 离线单函数回归（0 真机风险）**：验证 36 字节 trampoline 渲染 `"2.00 P"`、保留返回码、保留 `x19–x29/SP`、无缓冲区越界。
3. **`zr-qemu` 模拟器验证（0 真机风险）**：更新 `tools/zr/probe.py` 外部配置与早期引导地址，确认修改前后均可正常通过早期 boot。
4. **真机 RAM-only 内存注入验证（不写闪存，抠电池即还原）**：优先通过 USB 服务模式在内存中验证 `C 2.00 P` 显示生效。
5. **永久刷写评估（Stage F，最后一步）**：在完成 **① Ghidra 审完 C 2.00 升级器完整校验链路、② 无改动原包逐字节重打包闭环通过、③ 救砖预案文档化** 三项硬前提之前，绝不向真机闪存写入任何修改包。

---

## 5. 救砖与恢复模式现状调研（硬红线备忘）

依据本地备份 `/Users/jimmypan/git_repo/zr-opengate`（提交 `f80ad885`）的 `docs/recovery/static-analysis-r1.md`、`docs/recovery/fault-model.md`、`docs/recovery/boot-chain-map.md`，以及公开项目 [WonderLantern/z5-sapp-rescue](https://github.com/WonderLantern/z5-sapp-rescue) 与 [WonderLantern/wonder-lantern-z5](https://github.com/WonderLantern/wonder-lantern-z5) 的实证结论：

### 5.1 Nikon ZR C 2.00 当前**没有**已证实的冷启动救砖通道（Gate A 未满足）
- **无独立恢复入口**：截至 2026-12-15，ZR 上尚未定位冷启动 BootROM、独立恢复键组合、卡载救援路径或 A/B 双分区槽。虽然观察到 `eg` 之下存在不可通过普通升级改写的 Loader（版本地址 `0x40002504`），但其在 `eg` 损坏时的行为**未知**。
- **单槽原地擦写、无原子回滚**：ZR C 2.00 原厂闪存写入例程（`0xA02D4AEF4`）按 **128 KiB 块**原地擦写 `0x40000000..0x48000000` 窗口（读回比对、最多重试 6 次），**没有** A/B 槽或电源中断原子提交机制。
- **Linux 侧无法独立救砖**：`pt1` 设备树不含 watchdog、flash/MTD 或独立复位节点，Linux（运行在 CPU 3）完全依赖 `eg` 正常启动后由 RTOS 拉起，因此 `eg` 损坏时 Linux 不会启动。

### 5.2 为什么 RAM-only 是 ZR 研发期的“安全盾”
- 2026-12-05 真机实测（`n = 1`）：通过 USB 服务模式注入的 RAM 补丁在切换视频模式造成画面卡死后，USB 仍可读取状态，且**断电（拔电池）重装开机后 100% 恢复原厂状态**。
- **红线对照表**：
  - ✅ **可逆（抠电池必还原）**：纯只读 `0xF032` 内存抓取、纯内存态 RAM-only 补丁（不写闪存、不改持久化 NVRAM 设置）。
  - ⛔ **高危/当前不可软件自救**：向闪存写入未审计的 `eg`、刷写 `ex` / `_tps` / `vr` 副处理器分区、升级进度条中途断电或拔电池、写入会导致原厂固件无限重启的异常持久化设置（类似 Zf 曾出现的设置重启循环）。

### 5.3 来自 Z5 SAPP 救砖项目的通用工程教训（仅作未来参考，**不可直接套用于 ZR**）
- Z5（EXPEED 6，C 1.50）实证存在 `SAPP*.BIN` 卡载救援路径，但 **仅能救 MAIN，不能救损坏的副处理器 `ex`**；且砖机时主处理器可能提前带电，需“关机插卡 → 按住组合键再装电池”才能触发。
- Z5 社区明确警告：**不要轻易用官方整包反复覆盖 `ex/vr/_tp` 等副处理器**（曾有用户在进度第 1 格长时间停顿误拔电池导致彻底变砖）；一旦未来 ZR 真的进入 Stage F，应优先评估“单 MAIN 最小变更”并事先查明 ZR Loader 是否具备等价卡载恢复通道。

---

## 6. 里程碑 1 一键复核命令（Day-0 解出 `MAIN.bin` 后即跑）

```sh
# 先在本地已有 100% 明文 Z8 / Z9 上验证脚本本身：
.venv/bin/python tools/zr200_milestone1_version_ui.py --image donors/z8_0312_eg.bi --label "3.12 P" --backend-version "03.12" --check-llvm
.venv/bin/python tools/zr200_milestone1_version_ui.py --image donors/z9_0533_eg.bi --label "5.33 P" --backend-version "05.33" --check-llvm

# Day-0 解出 .local/stock/MAIN.bin 后立刻定位 ZR C 2.00 Hook 点并执行 Unicorn 模拟验收：
.venv/bin/python tools/zr200_milestone1_version_ui.py --image .local/stock/MAIN.bin --label "2.00 P" --backend-version "02.00" --check-llvm
```
