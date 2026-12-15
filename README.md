# zr_patch

Nikon ZR C 2.00 离线研究基线。先读 [AGENTS.md](AGENTS.md)。工程只保存输入指纹、可核查事实、源码和测试，不分发固件，不生成可刷写镜像。

## 本机复现

在本仓库根目录执行。默认门禁要求原厂 `ZR__0200.bin` 已在本地根目录且未被 Git 跟踪，缺失或指纹不符即失败。单独运行 `pytest` 与模拟器测试均不需要原厂文件。

```sh
/opt/homebrew/bin/python3.11 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python tools/gate.py
```

门禁先检查 Git 索引及未忽略的工作区候选文件，再校验事实、输入长度和 SHA-256，复算容器观测，最后运行单元测试。仅接收不超过 1 MiB 的白名单文本格式和空的 `reference/nikon-oss/.gitkeep`，拒绝二进制、符号链接、疑似私钥及长编码串；不扫描历史提交。`facts/` 的 JSON 文件以文件名为键联合应用 Draft 2020-12 Schema。五份历史研究记录用 `x-snapshot-sha256` 固定规范化 JSON（Python `json.dumps` 排序键、紧凑分隔符、默认 ASCII），`check_facts.py` 检查内容是否变化，不认定其中推论成立，不执行证据里的命令。

## Stage B：已有产物的部分测绘

```sh
.venv/bin/python tools/gate.py --stage-b
```

默认门禁检查快照结构和统计关系。`--stage-b` 额外读取本地 `donors/`、`recovered/`，核对 11 个原始 donor、两个参考文件和 `zr200_*` 产物的大小及 SHA-256，复算并逐项比较 `facts/zr200-symbols-seed.json` 和 `facts/zr200-stage-b-evidence.json`。后者的 `seed_sha256` 是前者的规范化 JSON 摘要。`tools/zr200_stage_b.py --write` 只创建缺失的快照，已有快照不一致时拒绝写入。两种门禁都不重新生成明文，不验证来源算法，不代表 Stage B 达标。

- 五个分区在 `memory-map.json` 中是容器范围假设，锚点散列取原包区间。`directory` 只接收通过完整性检查的目录。候选种子的位置也是原包偏移，但散列取自部分明文窗口，不是虚拟地址或原包密文字节。
- sec2 窗口从分区内偏移 32 开始，末端不含。统计按 ZR 文件自身的字节值和标签计算。排除与已有 4 MiB 前缀冲突的字节后，仅在标签 2 连续区间测绘。`linear_decode_bytes` 统计至少连续 8 个对齐、非零且可解码的 AArch64 字，排除跳过的数据和部分陷阱指令；数据可能误解码，不能替代已确认代码量。
- `bl_<引用数>_<偏移>` 要求至少两个直接调用点，目标起始 16 字节也须在解码区。按引用数降序、偏移升序保留前 1024 项。字符串要求可观测左边界、至少 6 个可打印 ASCII 字符、含字母并以可观测 NUL 结束。散列不含 NUL。相邻同寄存器 ADRP/ADD 只计数，不推断加载基址。所有候选均为 `hypothesis`，不写入正式 `symbols.json`。
- sec4 只核对历史 gzip 坐标、假设的扇区算术和两份 newc 样本边界。长度可解析不表示内容正确；空文件只记入清单。NISI、内核头及连续前 6 MiB 仍未确认，冲突见 `facts/unknowns.json`。

### 第二轮核验的判读

`tools/zr200_evidence.py` 直接复核锚点和统计量。历史脚本 `tools/zr200_mainos_consensus.py` 与 `tools/zr200_mainos_full.py` 的中间字节运算不等价；两份文件的最低位全都一致，支持系统性差异这一解释，但仅凭已有产物不能选定正确版本。此处只比对文件，未执行历史生成脚本。

`all_three_targets` 是三个筛选条件的交集：可观测对齐字中 BL 编码的指向计数与线性扫描一致、16 字节锚点在整个可观测对齐窗口中仅出现一次、首条指令有常见建栈形态。独立计数不要求连续 8 条指令，额外匹配可能是数据。满足三项也不等于真实函数，未满足的也可能是叶函数等正常代码。

`tools/zr200_stage2_finish.py` 中的注释误算了 gzip 和扇区坐标。按 2048 字节扇区，`0x566e9b` = 5,664,411 = 2765 × 2048 + 1691；2769 × 2048 = 5,670,912。按历史清单计算的 gzip 前缀区间（含 10 字节头）跨过假设的分界。这里只能排除“锚点证实了分界”这一说法。`cpio` 坐标则以解压样本为原点，额外要求零填充；断点后至少两个连续对齐条目才单列为 `detached_runs`，不计入连续前缀。

### 第三轮：公开源码交叉核对

```sh
.venv/bin/python tools/gate.py --stage-b --stage-b-oss
```

`--stage-b-oss` 单独使用时只需原厂输入、两份已登记的 CPIO 样本及 `reference/nikon-oss/ZR_v2.00-GPL_sources.tar.xz`。脚本核对归档和样本 SHA-256，只在内存中读取指定成员，不运行归档脚本、不导入系统信任库。结果见 `facts/zr200-linux-reference.json`。

- 依据公开 `ca-certificates-20190110` 的 NSS 数据、排除清单和服务端信任筛选规则，按 `.crt` 文件名字节序生成参考 PEM 包。这是可检验的排序假设，不是出厂构建证明。参考包有 128 张证书，共 200,061 字节，与第 9 项声明长度一致。该项开头 108,168 字节（70 张完整证书及下一张的部分内容）逐字节一致，首个分歧在解压样本偏移 120,304。其后 91,893 字节不计入匹配前缀，不等于每个字节都不同。
- 公开内核的 `.config` 和 `nikon-xxx_defconfig` 均指定空的 `CONFIG_INITRAMFS_SOURCE`，并支持外部 initrd 和 gzip。`usr/Makefile` 在这里选用 `scripts/gen_initramfs_list.sh` 的默认清单。356 字节样本的三个节点在顺序、名称、类型、权限、属主、属组和设备号上吻合。没有把这一结果当作出厂内核配置、完整归档或分区边界的证明。

### 第四轮：设备树尺寸和内容分开核验

```sh
.venv/bin/python tools/gate.py --stage-b --stage-b-oss --stage-b-dtb
```

`--stage-b-dtb` 需要原厂输入、同一份公开 GPL 归档、已登记的 `recovered/zr200_nisi_hypothesis.json`、[社区 1.11 DTS](https://github.com/fdkevin0/nikon-firmware-tools/blob/43d57a44632a192e68467ed63a260c7a7d40b3a2/analysis/ZR_decryption/linux/device_tree_1.dts)（相邻 `../nikon-firmware-tools` 工作树中的对应文件），以及 `clang`、`dtc`。本次为 Apple Clang 21.0.0、DTC 1.8.1。公开源码自带的 DTC 默认值为 `PHANDLE_BOTH`，用本机 `dtc -H both -b 0` 显式指定，`-H epapr` 作对照。校验 FDT v17 块边界和 DTB 往返一致性，只保存大小、警告类别及哈希，见 `facts/zr200-dtb-reference.json`。

`both` 下，pt1、pt0 和通用版分别为 3845、3168、3113 字节，前两者在假设的两个 4096 字节槽内分别余 251、928 字节；`epapr` 下前两者变为 3759、3098 字节。pt0 与社区 1.11 DTS 重编译的 DTB 哈希相同，另一份旧版 DTS 不完整，不做字节级比对。**这些结果不证明 C 2.00 固件内实际存放了哪份 DTB。**

有独立、来源可追溯的 C 2.00 Linux 分区明文时，将含末尾两字节的完整分区放在 `.local/stock/sec4.bi`，使用独立给出的 SHA-256：

```sh
.venv/bin/python tools/zr200_dtb_reference.py --check --sec4-sha256 "$SEC4_SHA256"
```

此命令只检验当前格式假设（分区起点 NISI、版本串 `020000`、四个小端表项）。按样本表项读取最后两个子镜像，分别比较几何和 DTB 全文摘要；任一不符返回非零。未指定样本时明确输出 `Firmware DTBs: NOT CHECKED`。不校验分区来源或 CRC，不提升固件事实等级。

### 第五轮：Main OS v2 勘误、2-2 平票隔离与模块 CRC-16/XMODEM

```sh
.venv/bin/python tools/gate.py --stage-b --stage-b-oss --stage-b-dtb --stage-b-v2
```

- `tools/zr200_stage_b.py` 改为显式校验第一轮冻结的 11 个 `recovered/` 文件，避免新增 v2/v3 产物污染第一轮快照；前四轮冻结快照（`zr200-symbols-seed.json`、`zr200-stage-b-evidence.json`、`zr200-linux-reference.json`、`zr200-dtb-reference.json`）保持逐字节不变。
- `tools/zr200_mainos_full.py` 已修复 v1 模 256 减法 Bug 为按位 XOR，并将 4-peer 中的 2-2 平票位置独立标记为 `ambiguous (3)`（明文置零并从全部锚点/种子中排除），写入新产物 `recovered/zr200_mainos_full_v2.bin` 与 `recovered/zr200_mainos_conf_v2.npy`，不覆盖已废弃的旧 `zr200_mainos_full.bin`。独立标量裁决脚本 `tools/zr200_adjudicate.py` 也修复了 `best_c=1` 初始化 Bug，结果见 `facts/zr200-mainos-errata.json`：前 4 MiB 非平票冲突 `345,309:0:0` 全归 `prefix_4mb`，`full_v2` 与独立裁决逐字节吻合（`4,194,304/4,194,304`）；全 81.6 MB 含 `305,579` 字节 2-2 平票。
- 前 64 KiB 反汇编如实分项记录：从 `0x0` 起的连续有效指令到 `0x394` 止（`229` 条，其中 `227` 条为全 confirmed，止于 `0x38c`）；开启 `skipdata` 统计全部 `15,924` 个对齐 confirmed 字，含 `8,991` 条有效指令、`6,687` 个零字、`150` 个 `.byte` 和 `96` 个陷阱字。不再使用“64 KB 0 无效指令”的停机假零口径。
- `patches/zr_package/package.py` 新增单模块校验函数 `verify_module_crc16()`（CRC-16/XMODEM，多项式 `0x1021`，初值 `0x0000`，大端 2 字节尾）。`facts/zr200-crc16-spec.json` 记录了本地 `Z_8_0312.dec`（5 模块 + 整包 `46de`）和 `Z_9_0533.dec`（6 模块 + 整包 `8adb`）的全量验证，以及 ZR C 2.00 五个 16B 对齐分区的就绪清单（当前均为 `incomplete`）。未来有完整恢复的独立分区时可用 `--section-file` 与 `--section-sha256` 单独核验 CRC16。

## C 2.00 容器与 MAIN 的验收边界

**目前没有通过完整性校验的 MAIN。** `0x260` 开始为 32 个 ASCII 空格，`0x280` 起的数据不满足候选明文目录头。以含标签的 body 为坐标，跳过首行后，461206 对相邻完整 256 字节行均不满足逐字节异或值恒定的条件。这不支持直接复用旧格式的重复填充假设，也不能据此判定实际编码或签名算法。`emulator_only` 是不可重打包的工程策略。

```sh
.venv/bin/python patch.py --check-envelope
.venv/bin/python tools/scan_base.py --check
.venv/bin/python tools/gate.py --require-main
```

前两条只核对可观测数据；最后一条要求全部模块 CRC、MAIN 扫描和两份导出文件均通过，缺明文时应失败。默认门禁会打印 `blocked_no_verified_main`，正式符号和 Cave 的空数组表示未执行完整扫描，并非没有命中。`tools/scan_base.py --write` 更新容器和完整 MAIN 的观测文件，已有不一致证据不会被覆盖。

`patches/zr_package/package.py` 实现的是候选明文格式校验器，不是 ZR 解码器。`patch.py --check` 和 `--extract-main` 默认只读原包；目录、模块连续性（支持旧版连续和现代 16 字节零填充对齐两种布局）、名称唯一性、各模块与整个 body 的 CRC-16/XMODEM 以及尾部填充全部通过才允许导出。明文格式当前仅通过合成测试与旧版 Z8/Z9 验证，不能据此宣称未解密原包已通过验证。

若后续在自有 ZR C 2.00 上通过只读方式取得本地 48 字节 AES-256-CTR 材料（严禁提交或外发），可直接使用 `tools/zr200_day0_unpack.py` 执行离线解密、16 字节对齐目录与全量 CRC16 校验、无改动原包逐字节往返自检及独占导出 `.local/stock/body.dec`（只读验收，不生成修改版固件）：

```sh
.venv/bin/python tools/zr200_day0_unpack.py --key-file .local/stock/zr_aes_key_iv.bin --solve-suffix-seed 138c3f279ade6b59 --write-body
```

完整背景、模拟器和 Fenestra 绑定清单、Stage A2 `FirmwareChkLib` 分析以及真机到货操作检查单见 `docs/zr200-roadmap-and-landscape.md`、`docs/zr200-qemu-fenestra-inventory.md`、`docs/zr200-day0-arrival-checklist.md` 与 `facts/zr200-chklib-analysis.json`。

若另有经授权且来源可核实的同版本明文 body（从空格标签开始，含尾部），放入忽略路径 `.local/stock/body.dec`。显式传入独立校验的 body 摘要，工具不自动信任同名文件：

```sh
.venv/bin/python patch.py --check --decoded-body-sha256 "$BODY_SHA256"
.venv/bin/python patch.py --extract-main --decoded-body-sha256 "$BODY_SHA256"
.venv/bin/python tools/scan_base.py --write --require-main --decoded-body-sha256 "$BODY_SHA256"
.venv/bin/python tools/gate.py --require-main
```

`.local/stock/MAIN.bi` 含末尾两字节大端 CRC，`MAIN.bin` 不含 CRC；拒绝覆盖、拒绝跟随符号链接。外部 body 会标记为 `external_plaintext`，其哈希与 CRC 只证明输入一致性，不证明该输入来自原包。目录偏移以 body 为原点；`container_file` 和 `main_file` 均为文件偏移，不是运行时地址。扫描仅记录连续至少 64 KiB 的零填充、候选版本文本和末尾 4096 字节内的身份文本，不能据此认定空间可执行或可用、文本被界面使用或 MAIN 兼容模拟器。

## 模拟器

默认使用相邻的 `../zr-qemu`，可用 `ZR_QEMU_DIR` 指定其绝对路径。启动 Colima/Docker；若没有 `zr-qemu-dev:ubuntu24.04`，先执行 `docker/zr-qemu.sh build-image`。首次构建需要联网获取公开依赖与上游 QEMU，之后复用 Docker 卷 `zr-qemu-build`。

```sh
docker/zr-qemu.sh build-qemu 4
docker/zr-qemu.sh test
.venv/bin/python tools/gate.py --qemu
```

最后一条将 `test` 接入本地门禁，不重复编译。构建和测试均不挂载本项目或固件，模拟器源码只读，构建时另挂可写的 `.local/` 保存 `build-manifest.json`。交互式 `shell` 会挂载本项目，不是无固件验收步骤。

## 官方开源参考

`reference/nikon-oss/` 保存尼康按 GPL/LGPL 等许可证公开的 ZR 源码归档及解压副本，仅供离线阅读和版本比较。该目录整棵树被 Git 忽略，不进入本仓库。

- [ZR C 1.11 源码页](https://imaging.nikon.com/imaging/oss/en/download/ZR_v1.11.html)，归档 `ZR_v1.11-GPL_sources.tar.xz`，页面标注发布日期 2026-03-17。
- [ZR C 2.00 源码页](https://imaging.nikon.com/imaging/oss/en/download/ZR_v2.00.html)，归档 `ZR_v2.00-GPL_sources.tar.xz`，页面标注发布日期 2026-11-24。

2026-12-15 下载后，两份外层归档大小均为 123,649,884 字节，SHA-256 均为 `876ec9b7baf279fabf2e2fbd9f1d6bdb53da250e096949703d5d1c94973f518d`。12 个内层组件的 SHA-256 也逐一相同，因此当前公开的 1.11 与 2.00 GPL 包内容一致；这只证明这两份源码归档相同，不代表两版相机固件相同。
- 许可证清单分别为 [ZR_v1.11-OSS_licenses.pdf](https://imaging.nikon.com/imaging/support/pdf/ZR_v1.11-OSS_licenses.pdf) 和 [ZR_v2.00-OSS_licenses.pdf](https://imaging.nikon.com/imaging/support/pdf/ZR_v2.00-OSS_licenses.pdf)。

归档包含 Linux、BusyBox 及网络、证书等第三方组件，也包含尼康提供的 AArch64 设备树、内核配置和平台驱动。用途是核对 Linux 侧硬件描述、驱动接口和 1.11 到 2.00 的源码差异，辅助模拟器研究。它不包含相机 Main OS 或完整固件源码，不能用于生成固件、重打包或刷写。各组件继续受其原始许可证约束；引用时记录对应固件版本和归档 SHA-256。

## 已验证基线（2026-12-15）

- Apple Clang 21.0.0、Python 3.11.12、Colima aarch64、Docker Server 29.5.2。
- REA 6.4.0、Ghidra 12.1.4、JDK 21。macOS ARM64 需要与主机架构匹配的原生 `decompile`；本机从同版本附带源码构建。用 `rea providers --format json` 检查新进程，在 IDE 中用 `user-rea.binary_session({})` 核对 `analysis_provider_candidates` 中 `ghidra` 的 `availability.status` 为 `available`。两者是不同进程；更换组件后若旧连接仍报告 `executable_missing`，重连该 MCP 服务。
- `zr-qemu` 提交 `a188b3726b91eab6ae7ea217d0550f62887d10cf`；QEMU 10.2.4，容器内 `/opt/zr-qemu-build/work/build/qemu-system-aarch64` 的本次 SHA-256 为 `63f79b0a07f341e859adc1fe26c623224ce245f5f85b16d2d35b56302938b783`，与构建清单一致。该值是本次记录，不是跨环境可复现性承诺。
- `tests/run.sh` 包含 33 项 Python 测试和 C 像素测试。`-machine help` 注册的 `nikon-zr-lab` 标注 **C 1.11**。没有加载 C 2.00、使用私有 `--resources` 或验证固件启动；不得据此填写已验证的符号、地址或 Cave。
