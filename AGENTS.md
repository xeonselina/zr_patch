# ZR 离线研究工程宪章

工程只面向离线工具链与开源 QEMU 模拟器。当前基线是 Nikon ZR C 2.00 输入身份校验和 **无固件** 模拟器测试，不是实机或固件启动验证。

## 工作协议：零人工查表

1. 先读 `facts/input.json`，核对输入身份，再查相关事实与 `unknowns.json`。换机型或版本必须重新建立证据，禁止沿用 Z8 或其他版本地址。
2. 凡能从 REA（Ghidra）、本地只读扫描脚本或 Docker 内 `zr-qemu` 动态观测得到的地址、偏移、结构体、回调、Cave 等技术事实，均由 Agent 自主发现、交叉验证、沉淀至 `facts/*.json`。不得要求用户手工查地址或查表。
3. 证据不足、相互矛盾或工具异常时，先自主诊断；记录未决问题及下一步，禁止猜测填值。只在产品需求决策或缺失必要的外部私有物理文件（如 `--resources`）时向用户确认。无固件测试不依赖这些资源。
4. 每次变更运行 `python tools/gate.py`。失败先修复，不能跳过检查、放宽断言或用空结果冒充验证。汇报实际命令、结果与未验证边界。

## 事实与证据

- `facts/symbols.json` 每条记录必须有 `id`、`address`、`status`、`anchor_bytes_sha256`、`evidence`。地址用小写十六进制字符串，锚点仅保留原始字节的 SHA-256，不保存原始字节。补丁代码只引用符号 ID，严禁硬编码裸地址。
- `hypothesis` 是有依据的假设，不作为已验证输入；`static_verified` 需本版本可复现的静态证据；`qemu_verified` 需同一版本的实际动态观测，并给出 `qemu_command`。无固件测试通过不能提升任何固件事实的等级。
- `evidence` 是非空数组；每项仅含 `rea_evidence_id`、`command` 或 `qemu_command` 之一。命令应可复现且不含私有路径、密钥、捕获内容。它们是审计文本，校验器不得执行。Schema 验证结构，Agent 负责核验证据及结论。
- 各文件内 ID 唯一。没有证据就保留空数组；未知项使用 `id`、`question`、`next_step`。新字段必须同步调整 Schema 和正反例测试。

## 不可越过的边界

- 原厂 `.bin`、`.bi`、私有捕获、内存转储、私有资源、提取物与本地分析数据库绝不提交或上传；禁止改后缀、编码或压缩后入库。私有工作数据只放 `.local/`，根目录原厂输入只读。源码中不得硬编码专有查找表。
- 禁止尝试绕过或伪造非对称数字签名或 Secure Boot；不刷机、不操作真实设备。不得把基线通过解释为可安装、可启动或安全认证。
- `../zr-qemu` 的 Git 跟踪文件不可修改。`../NikonFirmwarePatch` 仅参考工程分层、独立校验与测试模式。提交前人工复核候选内容；门禁不能识别所有伪装成普通文本的私有数据。

## 仓库索引

| 路径 | 职责 |
| --- | --- |
| `README.md`、`requirements.txt` | 环境复现、验收命令、依赖版本 |
| `docker/Dockerfile`、`docker/zr-qemu.sh` | 镜像、构建、无固件测试 |
| `facts/input.json` | 本版本唯一输入：文件名、大小、哈希与证据 |
| `facts/memory-map.json`、`facts/symbols.json`、`facts/caves.json` | 地址区域、符号、候选空间；空数组表示未建立事实 |
| `facts/unknowns.json` | 待验证事项及下一步 |
| `schemas/facts.schema.json`、`tools/check_facts.py` | 五份文件的封闭 Schema、语义检查、只读输入校验 |
| `tools/check_repository.py` | Git 暂存区及工作区候选文件隐私门禁 |
| `tools/gate.py`、`tests/` | 串行门禁、可选钩子和合成样本单测 |

激活 `.venv` 后统一执行 `python tools/gate.py`；未激活用 `.venv/bin/python tools/gate.py`。需要无固件回归时加 `--qemu`。未来链接校验 `--link`、独立 `--verify` 在实现前显式请求会失败，不得宣称已执行。
