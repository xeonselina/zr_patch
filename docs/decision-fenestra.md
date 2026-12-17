# zr_patch 定位决策：Fenestra 评估与 zr-c200 路线

日期：2026-12-15 ｜ 阶段：Stage 3 ｜ 状态：**已决策**
锚定提交：WonderLantern/Fenestra@main `21a88ca`；RdWing/Fenestra@z63-c201-port `a5e7975`

## 决策结论

**zr_patch 从"自研独立补丁器"转向"Fenestra 的 zr-c200 profile 移植 + 自研验收层"。**
不重写 Fenestra 已有的 core/SDK/repacker；保留并发展 zr_patch 的 facts/schemas/gate
体系作为移植的独立验收侧。真机刷写暂缓，跟随 Fenestra 新包装真机链路的官方闭合。

## 1. zr-c110 profile 完整度（对 2.00 意味着什么）

Fenestra upstream 已含 `targets/nikon-zr.json` + `src/platform/zr_c110/`，
支持 core、SDK、原生菜单、PTP 调试。`docs/repacker.md` 固定了 zr-c110 的原始包身份
（117,159,984 B，SHA-256 `43bf4f5f...`，即 ZR__0110）。

ZR C 2.00 必须重新测绘的（profile 不可复用部分）：
- Main OS 内全部 hook 地址、指令窗口、寄存器/栈约定（2.00 的 eg 比 1.10/1.11 大
  +909,872 B，内部布局有平移）
- SYSCTL 事件号、menu-hook 指纹、SYSCTL 表指纹（z63-c201 的文档模式：记录在
  `targets/*.json`）
- resident core 放置窗口（z63-c201 用 `0x401A0000`-`0x40200000`，须按 2.00 的
  DRAM copy window 重新解码，host/z63_placement.py 是范本）

**我们的 Stage 0/1 产出直接供给了测绘输入**：2.00 目录表（facts/zr200-directory.json）、
Main OS 10.77MB confirmed 明文（recovered/zr200_mainos_full.bin + conf 图）、
复位向量已验证。

## 2. z63-c201-port 移植清单对 ZR C 2.00 的可平移性

| z63-c201 成果 | 对 ZR 2.00 |
|---|---|
| 14 个 hook + guard@padding 模式（guard 落在最低 copy window 内） | **方法平移**，地址全部重测 |
| SYSCTL 事件模型（19=sync hook，20=startup-complete，8/24/25 关机/拔卡/插卡） | **大概率近平移**（Z6III/ZR 同代 EXPEED 7，事件表同源），需实测确认 |
| resident core 放置约束（解码原始 copy window，避开 uncopied padding；曾有 0x40910000 教训） | **方法直接复用**（host/z63_placement.py） |
| .wlm 模块系统、8.3 命名、manager/搜索、生命周期 inbox | **直接复用**（shared core，与机型无关） |
| package-z63 的"配对密文/明文重建 + CRC 修复 + 仅改头 [0x240,0x254)" | **方法平移**；参数重测 |
| 8 字节 digest suffix 本地供给 | **同样适用**；suffix 待获取（社区或 updater 反编译提取） |
| 全部产物 DO_NOT_FLASH | ZR 同样适用；**Zf C3.01 PR 已有真机成功报告**（WonderLantern/Fenestra#3），说明新包装真机链路并非不可能，只是 Z6III/ZR 尚未被官方 qualify |

## 3. 新包装重打包缺口分析（repacker.md + z63-c201-port 第 166-172/240-247 行）

重打包完整输入清单（全部"本地供给"，官方不分发）：
1. **48B AES key+IV** —— 我们不需要它做解密（keystream 复用已覆盖），但生成
   `.fxpatch` / 完整信封需要。获取路径：社区（WonderLantern/Ying/RdWing 持有）。
2. **8B digest suffix** —— 存于相机 updater；可从我们恢复的 Main OS updater 模块
   反编译提取（Stage 2/5 的工作），或社区获取。
3. **RSA-2048 公钥（PEM）** —— 用于重建信封 Field A；存于相机 updater，
   同样可从 Main OS 明文恢复中定位（256B 高熵模数 + updater 代码引用）。
4. r3 精确复现另需 releases/r3.json 的（非秘密）随机填充记录。

**判断：重打包三要素都可能从我们自己恢复的明文里自给自足**——这是 Stage 2
把 updater 模块列为优先测绘对象的理由。社区索取只是加速项，不是依赖项。

## 4. 许可证兼容性

Fenestra = CC BY-NC-SA 4.0（商业拍摄使用有豁免，禁止卖软件/收费代刷）。
- zr_patch 的 facts/schemas/gate、keystream 工具链（tools/zr200_*.py）保持自有，
  不衍生自 Fenestra 代码 → 不受其许可证感染。
- 未来若产生 `src/platform/zr_c200/` 之类的 Fenestra 内嵌代码，则该部分按
  CC BY-NC-SA 4.0 发布（提交到 Fenestra 生态，符合其 publication.md）。
- 结论：**工具链自有 + 平台适配层入 Fenestra 生态**，两者以 facts/*.json 为接口。

## 5. zr_patch 既有资产的去留

| 资产 | 处置 |
|---|---|
| facts/*.json + schemas/ | **保留为核心**——扩展为 zr-c200 的测绘与验收数据库 |
| tools/zr200_*.py（本次新建） | 保留，自有工具链 |
| tools/gate.py、62 项测试 | 保留为独立验收层（对标 Fenestra 的 verified.json 哲学：独立核验） |
| patches/zr_package/package.py、patch.py | **冻结**——不重写为 Fenestra 竞争者；其容器知识已并入 facts |
| Stage 3 原规划（image.py/linker.py/verify.py 自研链接器） | **取消自研**——复用 Fenestra 的 LLVM/ld.lld 管线与 host/displaced.py、native_binding_check.py |

## 后续工作分解（更新 Stage 2/5/6）

1. Stage 2（继续）：NISI 头/DTB 恢复；**updater 模块定位**（suffix + RSA 公钥自给）；
   ZR 1.11 获取（Wayback/社区）做跨版本 XOR
2. Stage 5：SYSCTL 事件与 menu hook 的 2.00 实测（zr-qemu 或 Fenestra emulator）
3. Stage 6：等 Fenestra 新包装真机链路闭合（跟踪 z63-c201-port 与 Zf PR#3 的
   physical-camera qualification 进展），或三要素集齐后按 z63 的
   "--unqualified-envelope" 模式自行评估
