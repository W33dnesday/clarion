# Clarion 本地小模型形式化验证专项工程规划书

> **文档目标**：专为在 Clarion 中引入、落地、微调并工程化运维“本地小型语言模型 + Verus 形式化验证”而编写的分步执行规划书。
> **硬件与现实基线**：按单机开发工作站 **Windows + Rust 1.100.0 + NVIDIA RTX 5070（12 GB VRAM）** 实况设计，兼顾无独显笔记本与纯 CPU CI 服务器。

---

## 一、 工程前提与硬件算力现实评估

在写第一行代码之前，先框定本机硬件的真实能力边界，避免规划脱离现实：

| 任务 | 推荐模型规格 | 显存占用（预估） | RTX 5070 (12GB) 实况结论 |
| :--- | :--- | :--- | :--- |
| **本地推理（默认主力档）** | 3B 参数 `Q4_K_M`（如 Qwen2.5-Coder-3B） | ~2.5 GB（含 4K KV Cache） | **极度宽裕**；支持 Best-of-4 并发批处理，单轮 < 300ms，不卡 IDE |
| **本地推理（进阶高难档）** | 7B–8B 参数 `Q4_K_M` | ~5.5–6.5 GB | **流畅可用**；适合攻克 Level B 业务精化与多步归纳证明 |
| **本地 SFT 微调** | 1.5B–3B QLoRA（NF4 + rank 16~32） | ~6–8 GB | **本机可直接训**，几小时即可产出专用权重 |
| **本地自博弈强化（RFT）** | 1.5B–3B 离线拒绝采样微调（Iterative RFT） | ~6–8 GB | **本机稳跑**（推理采样本与 QLoRA 更新分时复用显存） |
| **在线 GRPO 强化（7B）** | 7B 在线多组采样 + 梯度更新 | > 18–24 GB | **不硬扛本机显存**；本机跑 1.5B–3B，7B GRPO 短期按小时租单张云卡（24GB/48GB） |

### Windows 平台两项现实适配决策
1. **推理服务选型**：优先使用 **`llama.cpp`（`llama-server.exe` CUDA 版）** 作为 `clariond` 底层推理引擎——原生支持 **GBNF 文法 / JSON Schema 约束解码（Constrained Decoding）**，能从采样层保证哪怕 1.5B–3B 小模型也 100% 输出合法槽位 JSON，不会出现“解析 JSON 报错浪费轮次”。
2. **快速反例排雷（Falsification）选型**：Verus 官方提供原生 Windows 二进制；但 **Kani** 对 Linux/WSL2 依赖较强。工程上做双模式兼容：**Windows 原生模式默认用 `proptest`（100~300ms 随机边界快测）做 Step 1 排雷，WSL2 / Linux 环境下自动启用 Kani 有界模型检测**。

---

## 二、 系统模块与运行时交互总览

```mermaid
flowchart LR
    subgraph Dev["开发机 (Windows + RTX 5070)"]
        CLI["clarion-prove CLI"]
        EXT["slot_extractor (AST 槽位提取)"]
        FALS["fast_falsify (proptest / Kani 排雷)"]
        GUARD["ghost_guard (白名单 AST 防作弊校验)"]
        LOCK["clarion.proofs.lock (内容寻址证明锁)"]
        DAEMON["clariond (常驻进程 + 空闲卸载显存)"]
        LLM["llama-server (3B/7B Q4 + GBNF 约束)"]
        VERUS["Verus + Z3 (rlimit 硬限时)"]
    end

    subgraph CI["CI 服务器 (纯 CPU, 无 GPU, --no-ml)"]
        CICLI["clarion-prove --deterministic --no-ml"]
        CIVERUS["Verus + Z3"]
    end

    CLI --> EXT --> FALS
    FALS -->|"无真实反例"| DAEMON
    DAEMON --> LLM --> GUARD --> VERUS
    VERUS -->|"失败: 结构化报错回传 (最多5轮)"| DAEMON
    VERUS -->|"通过验收"| LOCK

    LOCK -->|"提交进 Git"| CICLI --> CIVERUS
```

---

## 三、 六阶段详细工程执行计划（Stage 0 → Stage 5）

### Stage 0：环境基建与基准靶场建设（第 1 周）

**本阶段目标**：把 Verus 校验器、本地推理引擎和“考卷”全部立起来，让后续每一项改动都有客观跑分，不做凭感觉开发。

#### 具体要做到什么
1. **工具链安装与版本锁定**：
   * 安装并固定单个 **Verus + Z3** 发布版本，记录精确版本号写入 `toolchain.lock`。
   * 部署 `llama-server`（CUDA 版），拉取两个基线开源模型权重：`Qwen2.5-Coder-3B-Instruct (Q4_K_M)` 与 `Qwen2.5-Coder-7B-Instruct (Q4_K_M)`。
   * 验证 `llama-server` 在 RTX 5070 上开启 JSON Schema 约束解码后的实测吞吐（tok/s）与显存峰值。
2. **搭建通用核心数据类型靶场（`benchmarks/core_types/`）**：
   * 编写 **6 大核心数据类型、共 36~48 个独立函数任务**，明确区分 **Level A（零越界/零溢出/零除零/必终止）** 与 **Level B（数学精化规约）**：
     * **T1 `BoundedVec<T, const N>`**：`push`, `pop`, `get`, `set`, `swap_remove`, `truncate`
     * **T2 `FixedRingBuf<T, const N>`**：`push_back`, `pop_front`, `get_at`, `clear`, `is_full`（重点考取模回绕）
     * **T3 `SortedSlice<T>`**：`binary_search`, `lower_bound`, `is_sorted`, `insert_pos`（重点考中点防溢出与循环终止）
     * **T4 `BitSet<const W>`**：`set_bit`, `clear_bit`, `test_bit`, `union_in_place`, `count_ones`（重点考位偏移边界与移位防溢出）
     * **T5 `ByteReader<'a>` / `Utf8Cursor<'a>`**：`read_u16_be`, `take_slice`, `skip`, `next_ascii_line`
     * **T6 `SlotMap<T>`**：`alloc`, `free`, `get_by_handle`（重点考空闲链表索引与代际句柄不变量）
   * 同步引入微软开源 **Verus-Bench** 中筛选出的 30 道数组/循环/算法题作为外部客观对照组（`benchmarks/verus_bench_subset/`）。
3. **建立纯符号零模型基线脚本（`bench_runner`）**：
   * 一键对全部基准题执行“不带任何循环不变量和 `assert` 的裸 Verus 验证”，自动记录：直接秒过数（Step 0 覆盖率）、失败题列表、每题具体错误类型与耗时。

#### 现实踩坑与避坑措施
* **Z3 单个难题死锁卡死整个跑分**：强制给 Verus 传 `--rlimit`（资源步数上限，不仅靠 wall-clock 超时，确保不同 CPU 速度下结果一致）+ 外层进程硬杀超时（如单次验证上限 5 秒）。

#### 本阶段验收标准（DoD）
* 一条命令跑完全部 ~70 道基准题并生成 `baseline_no_ml.json` 报告。
* 清晰定位出约 30~50 道“纯 Verus 自己过不了、必须补不变量/断言”的有效测试题。

---

### Stage 1：槽位协议、Ghost-Only 硬护栏与 `proofs.lock`（第 2 周）

**本阶段目标**：在完全不引入任何 AI 智力的前提下，先用纯确定性代码把**“安全防作弊框架”和“确定性复验机制”**做牢。

#### 具体要做到什么
1. **实现槽位提取器（`clarion-prove/src/slot_extractor.rs`）**：
   * 基于 `ra_ap_syntax` 或 `syn` 解析目标函数源码，自动识别并编号合法的幽灵注入点：
     * `loop_inv_k`：每个 `while` / `for` 循环头的 `invariant` + `decreases` 槽位；
     * `pre_assert_k`：关键索引 `a[i]`、除法 `a / b`、移位 `a << b` 或子函数调用前的 `assert` 槽位；
     * `post_proof_k`：函数返回前用于收尾证明 `ensures` 的 `proof` 槽位。
   * 生成“带槽位注释标记的只读视图”供后续发给模型阅读，同时在内存中锁定原文件字节偏移（Span）。
2. **定义槽位补丁 JSON 协议与 GBNF 文法**：
   ```json
   {
     "slots": {
       "loop_inv_0": "invariant 0 <= i <= self.len, self.len <= N\ndecreases self.len - i",
       "pre_assert_1": "assert((self.head + self.len) % N < N);"
     }
   }
   ```
   * 配套编写 GBNF 文法文件，在推理层禁止输出非约定键名和自由解释废话。
3. **实现白名单 Ghost-Only AST 校验器（`clarion-prove/src/ghost_guard.rs`）**：
   * **绝对不能仅用字符串黑名单/正则过滤**（极易被注释、空白或宏拼接绕过）；必须走**独立词法 + 语法树解析**：
     * **仅放行白名单节点**：`invariant`、`decreases`、`assert(...)`、`assert(...) by { ... }`、`reveal(...)`、以及 `proof { ... }` 内的只读幽灵表达式与引理调用。
     * **硬拦截红线**：`assume`、`admit`、`external_body`、`external`、`unsafe`、`#[...]` 任意属性标签、闭合括号/花括号逃逸（如试图填 `} fn evil() {`）、任何对 `exec` 变量的写入或 `return`/`break`/`continue` 控制流劫持。
4. **实现内容寻址证明锁（`clarion.proofs.lock`）**：
   * 计算目标函数“剔除槽位注释后的规范化 AST 哈希（`hir_body_sha256`）”，屏蔽空格/换行/格式微调。
   * 实现 `clarion-prove verify --deterministic --no-ml`：读取 `clarion.proofs.lock` → 核对哈希 → 经 `ghost_guard` 二次校验（防人工或外部恶意篡改锁文件！）→ 拼接临时验证文件交 Verus 复验。
5. **红队对抗单测套件（`tests/anti_cheat_redteam.rs`）**：
   * 编写至少 25 个恶意槽位载荷（含 `assume(false)`、注释拆词 `ass/*x*/ume`、大括号注入、`#[verifier::external_body]`、修改 `self.len = 0`、非法类型强转等）。

#### 本阶段验收标准（DoD）
* 25+ 个红队作弊单测 **100% 被 `ghost_guard` 拦截**（0 漏网）。
* 人工写出 5 道典型题（如 `BoundedVec::push`、`FixedRingBuf::push_back`、`SortedSlice::binary_search`）的槽位 JSON 写入 `proofs.lock`，运行 `--deterministic --no-ml` 100% 通过且单题复验耗时 < 1 秒。

---

### Stage 2：`clariond` 常驻验证副驾与零样本闭环（第 3–4 周）

**本阶段目标**：把本地小模型真正接进验证闭环，跑通端到端自动证明，并拿到真实的**裸模型基线数据与失败错因分布**。

#### 具体要做到什么
1. **实现常驻守护进程 `clariond`**：
   * 监听本地 IPC（Windows Named Pipe / `127.0.0.1` 随机端口 + 令牌认证），统一管理 `llama-server` 子进程生命周期。
   * **显存友好机制**：支持 `--idle-unload 300s`（连续 5 分钟无验证请求自动卸载模型释放 RTX 5070 显存，下次请求自动冷拉起），避免长期霸占开发者本机显存。
2. **实现手术刀式上下文裁剪器（`context_slicer`）**：
   * 从目标模块中仅抽取：当前函数（含编号槽位）+ 相关结构体与 `spec fn` 定义 + 静态符号引用的局部引理，把单次输入严格控制在 **1,500–2,500 tokens** 内。
3. **实现 Step 1 快速反例排雷（`fast_falsify`）**：
   * 唤醒小模型前，先对该函数的小规模具体化实例（如 `N = 4`、`T = u8`）执行 200ms 快速 `proptest`（或在 WSL2 下调用 Kani）；
   * 一旦抓到触发 Panic 或违反 `ensures` 的真实输入，**立即中止并输出具体反例值**，绝不让小模型对着真 Bug 瞎猜 5 轮。
4. **实现报错驱动的多轮证明修复引擎（`repair_loop`）**：
   * **结构化报错提取器**：解析 Verus 的 JSON 诊断输出，剥离冗长路径和无关噪音，提炼成精简结构：
     * 失败断言类型（`bounds_check` / `arithmetic_overflow` / `loop_invariant_init` / `loop_invariant_preserve` / `postcondition`）
     * 精确源码行与冲突表达式
     * 上一轮槽位填充内容
   * **搜索调度策略**：
     * Round 1：并行生成 **Best-of-4** 候选（温度梯队 `0.1, 0.3, 0.5, 0.7`）→ 全过 `ghost_guard` → 并发提交 Verus（并发数上限 = CPU 核心数 / 2）；
     * 若全失败：挑选**剩余报错数最少**的 1~2 个候选，拼入精简报错信息进入 Round 2~5 迭代修复；
     * 任一候选通过 → 立即取消同批次其余 Verus 子进程，持久化进 `clarion.proofs.lock`；
     * 超过时间/轮次预算（默认最多 5 轮或 12 秒）→ 优雅退出并返回诊断报告。
5. **零样本基线跑分与错因剖析**：
   * 分别用裸 3B 和裸 7B 模型跑完 Stage 0 的全部 ~70 道基准题，输出 `baseline_zero_shot_3b.json` 与 `baseline_zero_shot_7b.json`，将全部失败案例按四类归因打标：
     * A 类：Verus 语法幻觉（写出了 Verus 不认识的语法）
     * B 类：漏写关键边界不变量（如漏了 `0 <= i <= len` 或 `old(self)`）
     * C 类：缺少非线性/取模/位运算 `assert by` 提示
     * D 类：Z3 `rlimit` 超时（上下文引理过多或缺少 `#[trigger]`）

#### 本阶段验收标准（DoD）
* 裸 7B 模型在 Level A 基准集上跑通端到端自动落盘 `proofs.lock`，且所有通过题在 `--no-ml` 模式下 100% 确定性复验通过。
* 产出定量的错因分布表（明确告诉 Stage 3 微调到底要重点补哪类短板）。

---

### Stage 3：语料构建与专用证明小模型微调（第 5–7 周）

**本阶段目标**：通过定向语料 + 参数高效微调（QLoRA）+ 拒绝采样自博弈（Iterative RFT），把 **3B 本地小模型** 的 Verus 证明能力推高到实用线（甚至在垂直领域超过未微调的 7B/云端通用模型）。

#### 具体要做到什么
1. **构建 Clarion 槽位专用 SFT 数据集（目标 1.5 万~3 万条高质量样本）**：
   * **来源 1（开源清洗挖空）**：拉取 **`microsoft/Verus_Training_Data`**、`vstd` 与开源 Verus 数据结构库；用 `slot_extractor` 自动剥离其中的 `invariant`/`decreases`/`assert`，反向重构为 `(Sliced Code + Slots) -> 规范 Slot JSON` 样本，并全部回跑一遍 `ghost_guard` + Verus 验真（剔除版本不兼容或过不了编译的脏样本）。
   * **来源 2（多轮修复轨迹）**：把 Stage 2 零样本跑分中产生的真实 `(失败槽位 + Verus 结构化报错) -> 正确修复槽位` 轨迹整理入库；对裸模型解不出的高难代表题，可用强云端大模型批量跑一轮蒸馏出少量黄金修复轨迹（注意严格划分训练集与保留测试集，**严禁泄露评测集题目！**）。
2. **本机 QLoRA SFT 微调（RTX 5070 12 GB）**：
   * 以 `Qwen2.5-Coder-3B-Instruct` 为基座，使用 Unsloth / Axolotl / LLaMA-Factory 在本地执行 4-bit NF4 QLoRA（`r=32, alpha=64`，目标层 `q/k/v/o/gate/up/down_proj`，梯度检查点开启，最大序列长度 2048~3072）。
   * 重点监控验证集指标：**槽位 JSON 合法率、Verus 语法编译通过率（不再写假语法）、Pass@1 与 Pass@4**。
3. **验证器驱动的迭代拒绝采样自博弈（Iterative RFT，核心提分引擎）**：
   * 构造一个 **500~1,500 道通用核心数据类型合成变体题池**（对切片操作、环形索引、位操作、二分查找、状态计数器、游标解析做边界条件、整数位宽 `u8/u16/u32/usize`、组合逻辑的自动化变体生成）。
   * 执行 2~3 轮 **Expert Iteration（离线 RFT）**：
     1. 用当前微调版 3B 模型在题池上做 Best-of-8 探索 + 报错修复；
     2. 仅保留**通过 `ghost_guard` 且被 Verus 100% 验收通过**的最简成功轨迹（优先选 Token 更短、Z3 `rlimit` 消耗更低的优雅证明！）；
     3. 去重后混入冷启动数据再做一轮 QLoRA 微调；
     4. （可选进阶）若 3B 离线 RFT 触顶，短期租用单张 24GB/48GB 云卡对 3B/7B 跑一轮在线 **GRPO**（对 `ghost_guard` 违规给予 `-1.0` 强负奖励，彻底根除作弊倾向）。
4. **量化导出与回归验证**：
   * 合并 LoRA 权重 → 转换为 GGUF（`Q4_K_M` 与 `Q5_K_M` 对比评测），替换进 `clariond` 在**完全未见过的保留测试集**（T1–T6 留出题 + Verus-Bench 保留子集）上做严格防过拟合评测。

#### 本阶段验收标准（DoD）
* 专精 3B 本地模型（~2.5 GB 显存）：
  * Verus 语法有效率 **> 97%**；
  * 通用核心数据类型 **Level A 自动通过率 ≥ 80%**（单题中位耗时 **< 3 秒**）；
  * 在未见过的 Verus-Bench 保留测试集上通过率较裸 3B 提升 **≥ 25 个百分点**，且与裸 7B 打平或反超。

---

### Stage 4：L1 引理排序微模型与开发机工程硬化（第 8–9 周）

**本阶段目标**：解决项目代码量从“单文件 100 行”增长到“多模块上万行”后的扩展性瓶颈（Z3 上下文爆炸、显存争抢、并发死锁）。

#### 具体要做到什么
1. **L1 超微引理筛选器（MB 级，纯 CPU 毫秒级）**：
   * 收集项目内 `spec fn`、`proof fn` 与 `vstd` 引理索引；
   * 使用轻量静态符号匹配 + 极小型嵌入/GBDT 排序模型（AOT 编进二进制或轻量 ONNX CPU 推理，< 5ms），为当前函数精准筛选 **Top-8 候选引理**，显著降低 Z3 因量词泛滥导致的超时率。
2. **多级升级路由（Tiered Escalation）**：
   * 定义清晰的退出与升级协议：
     * Level 0：纯 Verus 200ms 秒过；
     * Level 1：本地 `clariond` 3B 专精模型 3 秒内解决 80%+ 常规题；
     * Level 2（可选）：自动切 7B 本地进阶模型再试 5 秒；
     * Level 3（可选/手动确认）：仅对极少数复杂非线性/多文件精化难题，导出脱敏后的最小切片供云端大模型接力或人类介入。
3. **开发机鲁棒性打磨**：
   * 无 GPU 机器自动降级 CPU 多线程推理并给出友好提示；
   * 强制 Z3 内存与进程数配额管理；
   * 为 IDE 提供清晰的进度流式回报（例如“正在验证 `RingBuf::push`：第 2/5 轮修复循环，已消解越界检查，剩余 1 条后置条件”）。

#### 本阶段验收标准（DoD）
* 在一个包含 50+ 函数、200+ 引理的多模块 `@verified_core` 测试仓中，单函数增量修改后的重新证明中位耗时 **< 4 秒**，无 Z3 内存雪崩或显存泄漏。

---

### Stage 5：融入 `cargo-clarion` 与零模型 CI 闭环（第 10 周）

**本阶段目标**：完成从“独立验证工具”到“Clarion 编译器原生子系统”的最后一公里集成。

#### 具体要做到什么
1. **对接 Phase 1 `clarion-driver`**：
   * 当 `clarion-driver` 扫描到 `@verified_core` 函数中存在 MIR 隐式 Panic 节点（如数组索引 `BoundsCheck`、除法 `DivisionByZero`）时，不再直接报编译错误，而是生成**验证义务清单（Verification Obligations）**转交 `clarion-prove`；
   * 只有当 `clarion-prove` 证明所有义务均成立（或 `proofs.lock` 复验通过）后，`clarion-driver` 才正式放行编译。
2. **CI 零模型确定性流水线**：
   * 提供标准 GitHub Actions / GitLab CI 模板：执行 `cargo clarion check --deterministic --no-ml`；
   * 若开发者修改了 `@verified_core` 代码却忘记更新 `clarion.proofs.lock`，CI 立即报错提示 `Proof lock stale for <fn_name>, run 'cargo clarion prove' locally`。
3. **数据回流闭环**：
   * 经开发者显式同意后，本地收集“本地模型失败但人类/云端最终解出”的匿名脱敏难例，作为下一版专精小模型迭代 RFT 的高价值语料。

#### 本阶段验收标准（DoD）
* 在一台**完全没有 GPU、完全未安装 `llama-server` 和任何模型权重**的纯 CPU 环境里，对包含 T1–T6 全套数据类型的示例仓库运行 `cargo clarion check --deterministic --no-ml`，100% 确定性通过且全仓复验耗时在数秒级。

---

## 四、 现实工程风险清单与对策

| 风险 | 发生概率 | 工程后果 | 提前规避策略 |
| :--- | :--- | :--- | :--- |
| **Verus 与最新 Rust 工具链版本错位** | 高 | 本机 `rustc 1.100.0` 与 Verus 内嵌 `rustc` 版本不一致导致编译报错 | 将 `@verified_core` 独立成子 Crate 并限制使用稳定 Rust 语法子集，由 `clarion-prove` 隔离调用 Verus 专属工具链，不污染主工作区工具链 |
| **微调过拟合到自家 6 个数据结构** | 中 | 在 T1–T6 上 95% 通过，换个新结构就掉到 20% | 严守训练/测试集隔离；每轮迭代必须同步评估外部未见过的 **Verus-Bench 保留集**，并混入 `Verus_Training_Data` 通用样本防灾难性遗忘 |
| **模型为了过关学会绕过护栏** | 中 | 试图拼凑边界语法骗过简单正则校验 | 护栏必须做**完整词法+语法树白名单校验**，并在 Stage 1 就建好红队单测；RLVR 训练时对触发护栏行为施加硬负分 |
| **证明对微调排版/重构太敏感** | 中 | 改个变量名或加个空行导致整份 `proofs.lock` 失效 | 哈希计算基于**去空白/去注释的规范化 AST**；对于重命名等小改动，将旧槽位作为 Round 0 种子提示喂给小模型，1 轮即可瞬时自愈 |
