# Nikon ZR C 2.00 研究全景、技术边界与自力更生路线（2026-12-15）

> 本文档整理截至 2026-12-15 的已实证事实、全网公开明文现状、纯离线与硬件路径的密码学边界，以及购置硬件（Nikon ZR vs 其他同代机型）的工程评估。  
> 本文档仅记录公开研究事实、哈希、方法论与决策边界，不含任何原厂固件明文、密钥材料或刷机操作指令。

---

## 1. 目标与核心约束

- **目标**：对官方 `ZR__0200.bin`（118,069,856 B，SHA-256 `3a0fc6a5d1de5db10075e12e9754a83717fb63457897d5c6d1f9a74db4612c50`）完成离线测绘、补丁开发、模拟器验证，并最终形成可运行的补丁方案（短期可优先评估内存态验证，长期面向 Fenestra `zr-c200` profile）。
- **外部前提**：将“依赖社区私下提供密钥/明文”视为 **不可行（0% 假设）**，规划完全自力更生的技术路径。
- **工程红线**（见 `AGENTS.md`）：
  - 原厂 `.bin` / `.bi`、提取明文、密钥材料绝不入库或外发；
  - 不绕过/伪造非对称签名或 Secure Boot；
  - 未完成 updater 全路径审计与救砖方案前，禁止对真机执行永久刷写（`DO_NOT_FLASH`）。

---

## 2. 为什么“无社区 + 纯软件”跨不过重打包门槛（第一性原理）

对 `ZR__0200.bin` 打永久补丁并重打包，需要更新的字段只有四类：

| 修改字段 | 局部明文/密钥流能否搞定 | 原因 |
| --- | --- | --- |
| 1. 补丁修改处的密文字节 | ✅ 可以 | AES-256-CTR 为按位异或，仅需改动偏移对应的 `K(x)` |
| 2. 分区末尾 2B CRC-16/XMODEM | ✅ 可以 | CRC16 线性可差分更新；`sec2` 原尾已测得 `Ver.02.00.i0\0` + `0x3ea1` |
| 3. 整包末尾 2B CRC-16/XMODEM | ✅ 可以 | 同样线性，无需未知区域明文 |
| 4. 外层头 `[0x240, 0x254)` 的 20B SHA-1 | ❌ **绝对不行** | `SHA1(完整 118 MB 明文正文[0x260:] + 8B 机型后缀)`。SHA-1 存在雪崩效应，缺任意 1 字节均无法算对摘要，相机升级器必然拒绝 |

**结论**：
1. **密码学硬边界**：AES-256-CTR 免疫已知明文密钥反推，RSA-2048 信封无法分解；仅靠公开 `.bin` 文件和算法，不可能反推出 48 字节 AES-256 key+IV。
2. **文件长度硬边界**：`ZR__0200.bin`（118.07 MB，`0x7099A60`）是目前体积最大的现代尼康 Z 固件，末尾 **428 KB**（`0x70310ED..0x7099A42`，含假设的 DTB1/DTB2 位置）没有任何其他已发布固件覆盖，纯靠跨文件异或数学上不可能凑齐 100% 明文。
3. **因此，自力更生给 2.00 打永久补丁的唯一生死门（Gate 0）**：必须独立取得 **48 字节全舰队共享 AES-256 key+IV**（以及 8 字节 ZR digest suffix，后者在拥有完整明文后可用本地 `tools/zr200_suffix_bruteforce.py` 在秒级校验 131,072 候选，或通过 Ghidra 查 `FirmwareChkLib`）。

---

## 3. 硬盘与全网公开的尼康明文现状（截至 2026-12-15）

### 3.1 尼康 Z 系列机型包装与离线解密矩阵

| 批次 | 机型 | 处理器 | 容器包装 | 能否纯离线公开拿 100% 明文 |
| --- | --- | --- | --- | --- |
| 旧 Z 系（8 款） | Z6、Z7、Z50、Z5、Z6II、Z7II、Z fc、Z30 | EXPEED 6（32-bit ARM） | 旧三表 XOR（`0x20` 头） | ✅ 可以（[WonderLantern/nikon-fw-key-tool](https://github.com/WonderLantern/nikon-fw-key-tool)） |
| 早期 EXPEED 7（2 款） | **Z9**（2021）、**Z8**（2023-05） | EXPEED 7（64-bit AArch64） | 旧三表 XOR（`0x20` 头） | ✅ 可以（本机 `donors/Z_8_0312.dec`、`Z_9_0533.dec` 已 100% CRC 验证通过） |
| 现代 EXPEED 7（5 款） | **Zf**（2023-09）、**Z6III**、**Z50II**、**Z5II**、**ZR**（2025-09） | EXPEED 7（64-bit AArch64） | `0x260` 扩展头 + RSA-2048 信封 + AES-256-CTR | ❌ **全网无公开完整明文或 48B 密钥** |

**为什么公开网络上没有后 5 款的明文或 key**：
- 所有公开开源仓库（[WonderLantern/Fenestra](https://github.com/WonderLantern/Fenestra)、[RdWing/z63patch](https://github.com/RdWing/z63patch)、[He0xD4C0/Nikon_Z5_2-firmware-research](https://github.com/He0xD4C0/Nikon_Z5_2-firmware-research/tree/main)、`fdkevin0/nikon-firmware-tools`）因版权与合规红线均禁止分发尼康明文和密钥材料。
- [WonderLantern/Fenestra#5](https://github.com/WonderLantern/Fenestra/issues/5) 维护者已明确证实：**5 款现代机型共享同一密钥流，但 48 字节密钥不公开**，研究者需自行解决解密输入。
- 纯离线公开分析中，即便 `fdkevin0` 收集了 148 个官方历史固件（8.79 GB，含 25 个现代包），对 ZR 1.11 Main OS 也仅恢复 21.2%（17.32 MB，其中 16.16 MB 为零填充）、Linux 仅 4.58%。

### 3.2 关键新情报：公开的 ZR C 2.00 零拆机只读方案（2026-12-07）

- 公开仓库 [alperkaganavci/zr-opengate](https://github.com/alperkaganavci/zr-opengate) 专门面向 **Nikon ZR 固件 C 2.00** 开展研究：
  - **密钥恢复（只读、不刷机、免拆机）**：文档与工具公开了通过原厂 USB 服务模式（`F032` 只读内存）恢复 48 字节固件包密钥的方法（`docs/key-recovery-r5.md`），同样按红线扣留了 48 字节密钥文件本身，要求机主在自有相机上复现提取。
  - **纯内存态补丁（RAM-only，不写闪存）**：通过原厂 USB 服务模式（`F033` + MMU 页重映射）在运行内存中打补丁，**不改动闪存**，断电/拔电池即 100% 恢复原厂状态。
- 截至 2026-12-15，[camerafirmwarehacks.com/nikon/zr](https://camerafirmwarehacks.com/nikon/zr) 记录：目前尚无面向普通用户的可永久安装 ZR 固件补丁；两个在研 ZR 项目均为面向 C 2.00 的 RAM-only 研究。

---

## 4. 本工程已完成资产与已纠偏事项（截至 2026-12-15）

### 4.1 已实证并落地的成果
- **目录与密钥轮换**：`ROTATED=false`，ZR C 2.00 五分区几何校验闭合（`facts/zr200-directory.json`、`facts/memory-map.json`）。
- **Main OS v2 勘误与平票隔离**（`facts/zr200-mainos-errata.json`）：
  - 定位并修复旧 `tools/zr200_mainos_full.py` 将按位 XOR 误写为模 256 减法的 Bug（影响全量 734,129 B，前 4 MiB 非平票冲突 `345,309:0:0` 全归 `prefix_4mb`）；
  - 将 4-peer 中的 2-2 平票独立标为 `ambiguous(3)` 置零排除（前 4 MiB 30,700 B，全 81.6 MB 305,579 B），验证 24 种 peer 排列顺序完全不变；
  - 前 81.6 MB 确认区 10,774,039 B（其中 ZR 非零 6,472,259 B、连续可解码 5,145,388 B、三项优先函数入口候选 293 个；前 64 KiB 连续有效启动代码止于 `0x394` 共 229 条，其中 `0x0..0x38c` 为 227 条全 confirmed）。
- **CRC-16/XMODEM 校验器**（`patches/zr_package/package.py`、`facts/zr200-crc16-spec.json`）：多项式 `0x1021`、初值 `0x0000`、大端 2B 尾，在 `Z_8_0312.dec`（5 模块 + 整包 `46de`）与 `Z_9_0533.dec`（6 模块 + 整包 `8adb`）上全量通过；ZR C 2.00 五分区为 16B 对齐，具备单分区独立验真入口。
- **官方 GPL 独立交叉验证**（`facts/zr200-linux-reference.json`、`facts/zr200-dtb-reference.json`）：
  - 官方 `ca-certificates-20190110` 源码生成 200,061 B 参考包，与样本第 9 项前 **108,168 B（70 张完整证书）逐字节匹配**；
  - 356 B 设备节点 CPIO 与公开 Linux 默认 initramfs 清单 3 节点完全吻合；
  - 公开 `nikon-xxx_pt1.dts` / `pt0.dts` 在内核默认 `PHANDLE_BOTH` 下分别编译为 3,845 B / 3,168 B，`pt0` 与社区 1.11 DTS 重编译 SHA-256 一致。
- **跨分区桥最新探针实测（尚未固化入 facts）**：
  - `Z6III` VR `0xFF` 桥（`0x55454D3..0x55B0E27`）解出 ZR 2.00 `sec2` 末尾 16 字节：`00 56 65 72 2e 30 32 2e 30 30 2e 69 30 00 3e a1` = **`Ver.02.00.i0\0` + CRC16 `0x3ea1`**；
  - `ZR 1.11` VR `0xFF` 桥（`0x54D2C00..0x559F808`）解出 374 条明文字符串（含 SOLID-OS / TOPPERS-FMP 1.4.0 内核源码路径）和 355 KB 零填充；
  - `_tpj01_0210.bin`（57,346 B，Z8/Z9/Z6III/Z5II/Zf 逐字节相同）解锁 ZR 2.00 `sec1` 前 57,332 B 精确明文。
- **Git 与门禁状态**：
  - 本地分支 `cursor/stage-b-verification-errata` 已提交本会话 29 个核心文件（`3211981`，未推送）；
  - 另一会话遗留的 `reference/fenestra-r3/*.fxpatch` 与 `facts/zr200-fenestra-r3-analysis.json` 已分别纳入隐私忽略规则与封闭 Schema 快照校验，全量门禁已恢复全绿。

### 4.2 已证伪/避坑的旧假设
- 不要沿用旧统计 `confirmed_code=110082`（测的是参考机非零字节，不是 ZR 代码）；
- 不要沿用 `0x566E9B` 锚定第 2769 扇区（实际为第 2765 扇区 + 1691 B，早于假设起点 6,501 B）；
- 不要去 ZR 原厂明文里搜索 Fenestra H6 的 `rtos.semaphore.wait` 等 capability 字符串（那些是 Fenestra 自身 SDK 名称，不在原厂固件中）；
- 不要指望用现代 GCC 交叉编译 GPL 4.14 内核机器码去直接异或对比加密后的 `sec4`（不同编译器机器码和偏移不匹配）。

---

## 5. 全量明文获取路径全景对比（H1–H7）

| 编号 | 路径 | 硬件/前提 | 物理破坏风险 | 能否拿到 100% 明文 / 48B key | 备注 |
| --- | --- | --- | --- | --- | --- |
| **H1** | **USB 服务模式只读内存** | 一台现代 EXPEED 7 真机 + USB 线 | **极低（零拆机、不写闪存）** | ✅ **已有 ZR C 2.00 公开只读验证路径** | 当前最优自力更生路径（见 `alperkaganavci/zr-opengate`） |
| **H2** | UART 串口 | 拆后盖焊线（`nkj-uart@0x0F000000`） | 中 | 视量产机是否保留控制台/shell 而定 | 无需首选，仅作 H1 失效备选 |
| **H3** | 拆闪存芯片读字库（NOR/NAND） | 故障主板 + 编程器/代拆代读 | 高（需焊接） | 🟡 能读到已安装运行时明文；若私钥在芯片安全区则未必含私钥 | 拆机门槛高，已有 H1 时不再优先 |
| **H4** | Linux 侧软件漏洞 | 真机 + Wi-Fi/PTP 漏洞挖掘 | 零拆机，但研发门槛极高 | 理论上可拿执行权 | 投入产出比远不如 H1 |
| **H5** | 尼康内部维修软件泄露 | 不可控 | 无 | 视运气 | EXPEED 7 尚未出现，不纳入主计划 |
| **H6** | Fenestra 公开 `.fxpatch` 反推 | 纯下载 | 无 | ❌ 仅 Z9 有公开补丁，ZR 无公开补丁 | 仅可学习 core/hook 架构 |
| **H7** | 纯软件多固件密钥流恢复 | 纯下载（最高可扩展至 27 个现代包 + DSP/AI 滑窗） | 无 | ❌ **数学上无法保证 100%**（且缺最后 428 KB） | 适合做局部测绘，不能单独过 SHA-1 门 |

---

## 6. 硬件选购评估：直接买一台 Nikon ZR 可以吗？

**结论：完全可以，而且只要预算允许，直接买 Nikon ZR 是当前最省事、兼容性最高的选择。**

### 6.1 Nikon ZR vs 买一台便宜的同代二手/故障机（如 Z50II / Zf）

| 维度 | 方案 A：直接买 **Nikon ZR**（推荐，若预算允许） | 方案 B：买便宜的同代机（如二手 **Z50II / Zf**） |
| --- | --- | --- |
| **与 `zr-opengate` 工具兼容性** | **100% 原生匹配**：已公开的零拆机只读提 key 和 RAM-only 机制就是直接在 **ZR C 2.00** 上跑通的 | 需自行把服务模式地址/流程移植到 Z50II 或 Zf（仍有额外逆向成本；仅 Z5II 有服务模式勘测记录） |
| **能否直接运行/验证你的 ZR 2.00 Patch** | **可以**：不仅能提 key，后续还能直接在真机上做 **RAM-only 无损实测**，终局也能跑自己的 ZR 补丁 | **不能**：提完 key 只能给 ZR 做离线/QEMU 研发，最后还是没有 ZR 机身可跑 |
| **全舰队密钥通用性** | 拿到的 48B key+IV 同样适用于全舰队（`ROTATED=false`） | 同样适用于全舰队（`ROTATED=false`） |
| **资金与风险成本** | 机身较贵；**必须严格遵守“只读/RAM-only 先行、未完备绝不刷闪存”** | 购置成本低得多，适合只想低成本验证 key 与 QEMU 的预算敏感方案 |

### 6.2 如果决定购买 Nikon ZR，务必注意 4 条铁律

1. **固件版本严格锁定在 C 2.00**：
   - 新机到手若是 C 1.01 / C 1.10 / C 1.11，用本机已校验 SHA-256 的官方 `ZR__0200.bin` 按尼康正常官方流程升级到 **C 2.00** 即可。
   - **切勿在未核实前升级到未来可能发布的 C 2.01 / C 3.00**——厂商后续版本可能封锁 USB 服务模式或轮换密钥。
2. **先做零风险阶段，不碰闪存**：
   - 到手后第一步只做**纯只读（read-only）密钥提取**，拿到 48 字节后立刻用本地指纹验真（`key SHA-256: 7d85432d...9804`、`iv SHA-256: f1a2ef70...5259`），然后把相机放回安全状态，全部反编译与补丁开发回到电脑离线完成。
3. **验证补丁优先走 `QEMU 模拟器 → RAM-only 内存注入` 双保险**：
   - 借助 `RAM-only` 模式，哪怕补丁有 Bug 最多造成画面卡死，抠电池重启即可 100% 还原原厂，彻底规避研发期刷砖昂贵机身的风险。
4. **永久刷写（Stage F）继续保持硬门槛**：
   - 只有在 **① 100% 解开 `ZR__0200.bin` 全部 5 分区并通过全部 CRC16**、**② 算出并验证 ZR 8B digest suffix（实现无修改原包逐字节重打包闭环）**、**③ 用 Ghidra 审完 C 2.00 升级器完整校验代码确认无额外签名阻断**、**④ 明确救砖预案（如 SAPP 恢复通道）** 之后，才考虑用最小无害 Patch（如改 1 个版本字符）做首次刷写评估。

---

## 7. 自力更生端到端路线图（买到 ZR 前后）

### 买到硬件前（今天即可零成本准备）
1. 保持全量门禁（`--stage-b --stage-b-oss --stage-b-dtb --stage-b-v2`）全绿基线；
2. 审阅 `alperkaganavci/zr-opengate` 公开文档与 `../fenestra-upstream/targets/nikon-zr.json`、`../zr-qemu`，确认 ZR C 2.00 拿到完整明文后第一时间要定位的符号列表与操作检查单；
3. 可选后台：用 Ghidra 对本地已有 100% 明文 `donors/z8_0312_eg.bi` 做 `FirmwareChkLib` 引用分析（Stage A2），提前熟悉尼康升级校验代码结构。

### 买到 ZR（并确认版本为 C 2.00）后
1. **Phase 1（1 天）**：按只读流程独立取得 48B key+IV → 指纹验真 → 解出 100% 完整 `ZR__0200.bin`（放入忽略路径 `.local/stock/body.dec`）→ 跑 `patch.py --check`、`scan_base.py --write --require-main`、`gate.py --require-main` 全部转绿 → 跑 `tools/zr200_suffix_bruteforce.py` 秒出 ZR 8B suffix → 做无改动原包逐字节重打包闭环验证；
2. **Phase 2（1–4 周）**：用 Ghidra 对完整 `MAIN.bin` 测绘目标 Patch 点（先做最小功能 Patch，再按需迁 `zr-qemu` 到 C 2.00 和移植 Fenestra `zr-c200`）；
3. **Phase 3（研发验证）**：先在模拟器跑通 → 再用 RAM-only 方式真机无损验证 → 只有满足全部硬门槛后再评估永久固件包刷写。
