# Clarion Phase 1 & Phase 2 工程架构与模块规格书

> **前置已锁定决策**：
> 1. **仓库唯一事实源**：标准 `.rs` 源码（Phase 1 聚焦 MIR 门禁 + `Rust → Clarion` 单向只读审阅透镜，暂不做双向编辑与 LSP 代理）。
> 2. **对抗级安全基线**：Phase 1 同步纳入针对 `Cargo.toml`、`Cargo.lock`、`.cargo/config.toml`、`build.rs`、过程宏与隐藏链接段的前置构建门禁与沙箱化执行。
> 3. **验证核首个靶场**：Phase 2 `@verified_core` 聚焦**通用核心数据类型**（BoundedVec、RingBuf、SortedSlice、BitSet、Utf8Cursor、Generational Arena 等）。

---

## 一、 编译器工具链 Workspace 模块拆分

Clarion 自身是一个标准的 Rust Cargo Workspace，核心分为 7 个职责解耦的 Crate：

```text
clarion/
├── Cargo.toml
├── crates/
│   ├── clarion-cli/        # 入口命令 `cargo-clarion` (check / lens / cap / prove / lock)
│   ├── clarion-guard/      # Stage -1 对抗级前置门禁：锁文件/build.rs/proc-macro 校验 + OS 构建沙箱
│   ├── clarion-driver/     # 自定义 rustc 驱动 (RUSTC_WORKSPACE_WRAPPER)：HIR/MIR 效果、Panic、Freeze、Drop、@lock 校验
│   ├── clarion-caps/       # `.cl.cap` 能力账本解析器、Cargo.lock 摘要绑定 + 依赖树 MIR 自动纯度推断
│   ├── clarion-lens/       # 基于 ra_ap_syntax (Rowan CST) + Driver 语义叠加层的 `Rust → Clarion` 只读投影引擎
│   ├── clarion-marks/      # 唯一经人工审计的极简标记宏库 (零逻辑，仅用于标注 @verified_core / @with / @lock)
│   ├── clarion-prove/      # [Phase 2] Verus 桥接、槽位级 Ghost-Only 护栏、Kani 反例排雷与 proofs.lock 管理
│   └── clariond/           # [Phase 2] 常驻本地推理守护进程 (1.5B~7B 量化 SLM + L1 引理排序微模型，Local IPC)
└── extensions/
    └── vscode-clarion/     # 轻量只读审阅透镜插件（只渲染投影视图与诊断徽章，不接管 rust-analyzer LSP）
```

### 总体执行管线

```mermaid
flowchart TD
    CMD["开发者 / AI / CI 执行 cargo clarion check"] --> G0

    subgraph S_Neg1["Stage -1：对抗级前置冻结门禁 (clarion-guard，在 cargo 启动前运行！)"]
        G0["校验 Cargo.toml / Cargo.lock / .cargo/config.toml / rust-toolchain.toml 哈希"]
        G1["扫描所有 build.rs 与 proc-macro=true 依赖是否在 clarion.policy.lock 签批白名单内"]
        G2["拦截危险路径：越界 include!/path 依赖、未签批 git/patch 源"]
        G0 --> G1 --> G2
    end

    G2 -->|"任一越权变更 → 在执行任何构建脚本前直接中止"| Block1["硬拒绝：需人类审签更新 policy.lock"]
    G2 -->|"全部通过 → 启动无网/受限写沙箱化 Cargo"| D0

    subgraph S_0["Stage 0：宏展开后语义与安全真值分析 (clarion-driver / rustc_driver)"]
        D0["HIR 阶段：校验 @lock 规范签名哈希 + 封堵 asm!/extern/link_section/init_array"]
        D1["MIR 阶段 (drops_elaborated)：全路径 Panic 扫描 + Drop 显式追踪 + Copy/Freeze 查询"]
        D2["跨函数/跨 Crate 调用图：DefId 效果传播 + 闭包效果多态 + clarion.caps.lock 污点判定"]
        D0 --> D1 --> D2
    end

    D2 -->|"产出 SemanticOverlay.json + 精确 Span 诊断"| Out1["门禁判定 (Pass / Fail)"]
    D2 -->|"供审阅使用"| L0["Stage 1：clarion-lens (Rowan CST + SemanticOverlay → Clarion 只读审计视图)"]
    D2 -->|"Phase 2：@verified_core 模块"| P0["Stage 2：clarion-prove (Verus + Kani + clariond 证明闭环)"]
```

---

## 二、 Phase 1 详细工程设计

### 模块 1：对抗级构建期前置门禁（`clarion-guard`）

> [!CAUTION]
> **为什么必须放在 `cargo` 启动之前（Stage -1）？**
> 一旦调用 `cargo check`，`cargo` 会**先于 `rustc_driver` 检查**编译并执行 `build.rs` 和过程宏。如果一个对抗性 AI 在 `build.rs` 或新引入的过程宏里写入网络渗出、改写源码或植入后门，等到 MIR 检查运行为时已晚。

`clarion-guard` 在触碰 `cargo` 之前执行 4 条硬核校验，并依托仓库根目录由人类签名的 **`clarion.policy.lock`** 运行：

1. **构建清单与工具链冻结**：
   * 计算 `Cargo.toml`、`Cargo.lock`、`.cargo/config.toml`、`rust-toolchain.toml` 的规范哈希。
   * 在 `--agent`（AI 提交）模式下，上述文件的任何未签批改动（尤其是 `.cargo/config.toml` 篡改 `rustc-wrapper`、`linker`、`rustflags` 或环境变量）**直接阻断**。
2. **`build.rs` 与 `proc-macro` 零容忍白名单**：
   * 遍历 Cargo 元数据（纯静态解析 `Cargo.toml` + `Cargo.lock`，不执行脚本），列出所有包含 `build.rs` 或 `proc-macro = true` 的工作区与第三方 Crate。
   * 仅允许哈希匹配 `clarion.policy.lock` 的已知过程宏（如 `serde_derive@1.0.217`）与 `build.rs` 执行；工作区新增 `build.rs` 或过程宏必须人类显式签批。
3. **沙箱化 Cargo 执行**：
   * 调用 `cargo` 时强制施加 `--offline --locked`，并在 OS 级轻量沙箱中运行（断网、只允许写 `target/` 目录、禁止读取用户敏感目录如 `~/.ssh` / `~/.aws` / 环境变量密钥）。
4. **底层逃生门全面封堵（配合 `clarion-driver` HIR 扫描）**：
   * 禁止未审签的 `extern "C"` / FFI、`core::arch::asm!` / `global_asm!`、`#[no_mangle]`、`#[export_name]`、`#[link_section]`（防止通过 `.init_array` 在 `main()` 之前静默执行恶意代码）、越界 `include!`/`include_str!`/`include_bytes!`。

#### `clarion.policy.lock` 示例结构

```toml
schema_version = 1
mode = "strict"

[manifests]
cargo_lock_sha256 = "e3b0c44298fc1c149afbf4c8996fb924..."
cargo_config_sha256 = "none" # 禁止未审签 .cargo/config.toml

[approved_build_scripts]
# 仅允许签批过的精确版本运行 build.rs
"serde@1.0.217" = { build_rs_sha256 = "8f14e45f..." }

[approved_proc_macros]
"clarion-marks@0.1.0" = { crate_sha256 = "9c1185a5...", trusted_internal = true }
"serde_derive@1.0.217" = { crate_sha256 = "4d186321...", audit_post_expansion = true }
```

---

### 模块 2：HIR / MIR 语义真值与门禁内核（`clarion-driver`）

`clarion-driver` 通过 `RUSTC_WORKSPACE_WRAPPER` 接入 `rustc_driver`，选择在 **`mir_drops_elaborated_and_const_checked`** 阶段提取核心语义——原因极其关键：
* **已完成宏展开**：`@derive` 与所有函数宏的真实产物全部暴露无遗。
* **已完成 Drop 细化**：作用域结束时的隐式析构已展开为显式 `TerminatorKind::Drop` / `drop_in_place`，无处隐藏。
* **尚未被过度内联破坏结构**：每个调用点的 `DefId`、泛型实参和原始 `Span` 完整保留。

#### 五大核心分析 Pass

| Pass | 挂钩点 | 精确判定逻辑 |
| :--- | :--- | :--- |
| **1. `@lock` 规范契约核验** | HIR (`after_analysis`) | 提取带 `#[clarion::lock("id")]` 的函数签名、泛型约束、`with(...)` 效果集与规约表达式，序列化为**去排版噪声的规范 HIR AST 哈希**，与 `clarion.locks.toml` 比对；不匹配即阻断 AI 提交。 |
| **2. 五态所有权与 `Freeze` 分类** | THIR / MIR 类型查询 | 对每个形参、接收者与调用实参调用 `ty.is_copy_modulo_regions(tcx, param_env)` 与 `ty.is_freeze(tcx, param_env)`：区分 `copy`、`read`（`&T` 且 `Freeze`）、`shared_mut`（`&T` 且 `!Freeze`）、`mutate`（`&mut T`）、`take`（`!Copy` 值移动）。 |
| **3. 全路径零 Panic 检查** | MIR CFG 扫描 | 遍历 MIR BasicBlock：① 任何 `TerminatorKind::Assert`（`BoundsCheck`、`DivisionByZero`、`RemainderByZero`、`Overflow`、`ResumedAfterReturn`）；② 任何可达 `core::panicking::*` / `std::rt::begin_panic` / 已知 panicking std API 的 `Call`。在 `@guarded_shell` 直接报错；在 `@verified_core` 标记为“待 Phase 2 Verus 消解的验证义务”。 |
| **4. `DefId` 效果格与防逃逸传播** | 跨函数 MIR 调用图（不动点迭代） | ① **直接调用**：查 `DefId` → 内建效果映射（`std::fs`→`Fs`、`std::net`→`Net`、`std::time`→`Clock`、`std::env`→`Env`、静态可变/全局 `OnceLock`→`SharedState`、`unsafe`块→`Unsafe`）或查 `.cl.cap`。② **隐式 `Drop`**：沿 `TerminatorKind::Drop` 解析具体 `T::drop` 的 `DefId` 并合并效果。③ **闭包效果多态**：对 `Fn`/`FnMut`/`FnOnce` 泛型参数，按调用点传入的具体闭包 `DefId` 实例传播效果。④ **动态分发 `dyn Trait`**：除非该 Trait 在策略中声明了效果上限，否则统一打标 `DynamicEffect(TraitDefId)` 阻止静默偷渡。 |
| **5. 宏展开副作用归因** | `Span::ctxt()` 回溯 | 若 MIR 中检测到的 `Unsafe` / `PanicRisk` / 副作用源自宏展开（`span.from_expansion()`），沿展开链回溯到用户源码中的宏调用行，生成**宏审计诊断徽章**（如 `@derive(CustomMacro) // [!] macro expands to: +PanicRisk, +Fs`）。 |

#### Rust 源码上的轻量标注方案（兼容稳定版日常开发）
在标准 `.rs` 中引入零逻辑的 `clarion-marks` 属性宏（普通 `cargo build` 下为空操作，不引入任何运行时成本；仅在 `clarion-driver` 扫描时读取）：

```rust
#[clarion::guarded(with = [Net, Async], lock = "fetch_quote_v1")]
pub async fn fetch_quote(url: &str) -> Result<PriceQuote, QuoteError> {
    let resp = reqwest::get(url).await.map_err(|_| QuoteError::NetworkFailed)?;
    let body = resp.text().await.map_err(|_| QuoteError::ReadFailed)?;
    let quote: PriceQuote = serde_json::from_str(&body).map_err(|_| QuoteError::InvalidJson)?;
    Ok(quote)
}
```

---

### 模块 3：密码学能力账本与 MIR 自动纯度推导（`clarion-caps`）

`clarion-caps` 在 `cargo clarion cap sync` 时，使用 `clarion-driver` 对依赖树中的外部 Crate 做一次全图 MIR 扫描（无需 nightly `rustdoc JSON`）：
* 若某外部函数及其全部传递调用均**不含 `unsafe`、不含 FFI/内联汇编、不含全局 `!Freeze` 写、不含可达 Panic 路径** → 自动写入 **Tier 0 (`verified_pure`)**。
* 若含 `unsafe` / FFI / 系统调用 → 自动归入 **Tier 3 (`unverified`)**，并输出最小叶子节点清单（精确到函数名与行号），等待人工审计签批为 Tier 1 或 Tier 2。

#### `clarion.caps.lock` 示例结构

```toml
schema_version = 1

[[crate]]
name = "serde_json"
version = "1.0.138"
checksum = "d434192e7320..." # 强绑定 Cargo.lock，版本变化自动失效
default_tier = "tier3_unverified"

[crate.overrides]
"serde_json::from_str" = { tier = "tier1_audited_pure", panic_free = true, effects = [], auditor = "alice", audit_date = "2027-01-01" }
"serde_json::Value::index" = { tier = "tier2_capability", effects = ["PanicRisk"] }

[[crate]]
name = "reqwest"
version = "0.12.12"
checksum = "91a8bc7f..."
default_tier = "tier3_unverified"

[crate.overrides]
"reqwest::get" = { tier = "tier2_capability", effects = ["Net", "Async"], auditor = "alice" }
"reqwest::Response::text" = { tier = "tier2_capability", effects = ["Net", "Async"], auditor = "alice" }
```

---

### 模块 4：只读审计透镜与最小投影语法（`clarion-lens`）

`clarion-lens` 读取原始 `.rs` 文件（通过 **`ra_ap_syntax` Rowan CST** 保留所有注释与结构）以及 `clarion-driver` 输出的 `SemanticOverlay.json`，实时渲染出清爽、信息高密度的 **Clarion 只读审计视图**。

#### 投影效果对比示例（直观展示审阅信息密度跃升）

**仓库中的原始 `.rs`（AI 编写，表面看起来很干净）：**
```rust
#[derive(Debug, MysteryDerive)]
struct AuditCtx<'a> {
    counter: &'a AtomicU64,
    cache: Vec<u8>,
}

fn process(ctx: &AuditCtx, idx: usize, file: TempGuard) -> u64 {
    let val = ctx.cache[idx] as u64;
    ctx.counter.fetch_add(val, Ordering::Relaxed) / (idx as u64)
}
```

**Clarion 只读审计透镜投影视图（所有隐藏风险无所遁形）：**
```text
@derive(Debug)
@derive(MysteryDerive)   // [!] MACRO AUDIT: expands to +Unsafe, +Net
data AuditCtx['a] do
    counter: shared_mut['a] AtomicU64   // [!] interior mutability (!Freeze)
    cache: Vec[u8]
end

fn process(
    ctx: shared_mut AuditCtx,           // 自动识别因嵌套 AtomicU64 导致 !Freeze
    idx: usize,                         // Copy 类型，无所有权负担
    take file: TempGuard                // [!] implicit drop_effect!(Fs) on scope exit
) -> u64
    with SharedState, Fs, PanicRisk     // 自动推导出的真实效果，与声明不符即标红！
do
    let val = panic_risk!(bounds_check: ctx.cache[idx]) as u64
    let old = ctx.counter.fetch_add(val, Ordering.Relaxed)
    return panic_risk!(div_by_zero: old / (idx as u64))
    // <-- [!] implicit drop(file) triggers TempGuard::drop with Fs
end
```

---

## 三、 Phase 2 详细工程设计：面向通用核心数据类型的神经符号验证核

### 1. `@verified_core` 语言子集边界（面向通用核心数据类型 Co-Design）

为了让 Verus + 本地小模型（1.5B~7B）在通用核心数据类型上达到极高的自动证明成功率，`@verified_core` 强制执行如下精简子集规则：
* **允许**：泛型类型参数 `T`（不透明值或实现纯 Trait）、常量泛型 `const N: usize`、结构体与枚举、`&self`（强制 `Freeze`）与 `&mut self` 原地修改、结构化 `while`/`for` 循环、数组/切片/`Vec`/基础整数与位运算。
* **禁止**：`async`/`await`、`unsafe`、内部可变性（`!Freeze`）、返回可变引用（`fn get_mut(&mut self) -> &mut T` 这类复杂借用预言模式在首期先限制，改用 `set(idx, val)` / `replace(idx, val)` / 闭包就地修改模式，规避 Verus 当前最易卡壳的借用难题）、动态分发 `dyn Trait`、任意过程宏。

### 2. 通用核心数据类型验证靶场（6 级渐进基准库）

Phase 2 直接以这 6 个通用核心数据类型作为研发验证靶场，形成从 **Level A（全自动零 Panic 安全证明）** 到 **Level B（功能精化正确性证明）** 的清晰验收阶梯：

| 阶梯 | 核心数据类型 | Level A（编译器自动生成规约，目标全自动证过） | Level B（人类 `@lock` 规约，验证数学精化模型） |
| :--- | :--- | :--- | :--- |
| **T1** | **`BoundedVec<T, const N: usize>`** | `push`/`pop`/`get`/`swap_remove` 零越界、零长度溢出 | 逻辑视图 `Seq<T>` 精确对应每个元素操作 |
| **T2** | **`FixedRingBuf<T, const N: usize>`** | 环形头尾指针取模回绕绝不越界、无除零与下溢 | FIFO 队列语义（`enqueue`/`dequeue` 严格等价 `Seq<T>`） |
| **T3** | **`SortedSlice<T: Ord>` + 二分检索** | 中点 `lo + (hi - lo) / 2` 无溢出、切片索引零越界、循环必终止（`decreases`） | 返回 `Ok(i)` 必满足 `s[i] == key`，`Err(i)` 必满足插入点有序 |
| **T4** | **`BitSet<const W: usize>`** | 词索引 `bit / 64` 与位偏移 `bit % 64` 零越界、移位不溢出 | 与数学集合 `Set<usize>` 同构（并/交/差/计数不变量） |
| **T5** | **`ByteReader<'a>` / `Utf8Cursor<'a>`** | 游标推进与子切片提取零越界、UTF-8 边界合法不 Panic | 零拷贝解析字节消耗守恒（`consumed + remaining == total`） |
| **T6** | **`SlotMap<T>` / 代际句柄 `Arena<T>`** | 空闲链表索引零越界、代际计数溢出安全保护 | 无 ABA 悬垂句柄（已释放旧句柄 `get` 恒返回 `None`） |

### 3. 结构化槽位协议（从构造上杜绝小模型作弊）

为了彻底消除小模型“改业务代码、弱化规约、偷插 `assume`”的顽疾，`clarion-prove` **不让小模型输出完整源代码文件**，而是采用**槽位填空协议（Slot-Constrained Synthesis）**：

1. **提取幽灵槽位**：`clarion-prove` 解析目标函数的 AST，只在合法位置自动注入带编号的幽灵槽位标记：
   * `slot:loop_inv_k`（循环头不变量与 `decreases` 槽位）
   * `slot:pre_assert_k`（关键索引/算术操作前的 `assert(...)` / `assert by` 提示槽位）
   * `slot:post_proof_k`（函数返回前的辅助引理调用槽位）
2. **受限输出与白名单 AST 校验**：
   * `clariond`（1.5B~7B SLM）仅返回一个 JSON 映射：`{ "loop_inv_0": "invariant 0 <= i <= self.len, ...", "pre_assert_1": "assert(idx < N);" }`。
   * `clarion-prove` 用独立词法/语法器解析每个槽位字符串，**白名单仅放行** `invariant`、`decreases`、`assert`、`assert by`、`reveal`、纯 `proof fn` 调用；若出现任何 `assume`、`admit`、`external_body` 或非幽灵语句，毫秒级拦截丢弃。
3. **Kani 快速排雷先行**：
   * 在进入多轮 SLM 循环前，先对小边界实例化参数（如 `N = 4`）并行跑一次 Kani 有界模型检测或快速属性测试；若 200ms 内抓到真实反例，直接指出代码 Bug，绝不浪费算力证伪命题。

### 4. 确定性验证产物锁（`clarion.proofs.lock`）

一旦某组槽位填充通过 Verus + Z3 数学验收，立刻持久化进仓库根目录的 `clarion.proofs.lock`：

```toml
schema_version = 1
verus_version = "0.2026.x"
z3_version = "4.13.x"

[[proof]]
def_path = "core_types::ring_buf::FixedRingBuf::push"
hir_body_sha256 = "7a91c3e8..."     # 绑定函数可执行体与规约的规范哈希
spec_level = "LevelA_AutoSafety"
verified_ms = 142

[proof.slots]
loop_inv_0 = ""
pre_assert_0 = "assert((self.head + self.len) % N < N);"
```

* **开发期**：改动函数导致 `hir_body_sha256` 失效时，`clarion-prove` 自动唤醒本地 `clariond` 增量重搜该单个函数的证明并刷新锁文件。
* **CI / 发布期**：执行 `cargo clarion check --deterministic --no-ml`，直接按 `clarion.proofs.lock` 注入已验证槽位供 Verus 复验，**全程零模型、零 GPU、100% 确定性复现**。

### 5. `clariond` 本地小模型训练与选型方案

* **开发机默认规格**：
  * **L1 微模型（内嵌二进制，~1MB）**：轻量双塔/GBDT 引理排序器，负责从 `vstd` 与项目引理库中挑选 Top-8 引理，防止 Z3 上下文爆炸。
  * **L2 证明小模型（`clariond` 常驻）**：标准档 **3B Q4_K_M**（约 2GB 内存，纯 CPU/Mac 流畅运行，主攻 T1–T5 Level A 自动证明）；进阶档 **7B Q4_K_M**（约 4.5GB 内存，主攻 T3–T6 Level B 功能精化证明）。
* **RLVR 专精训练路线**：
  1. 以现有开源 Verus 代码库（`vstd`、`verus/examples`、开源验证数据结构）为冷启动，自动剥离其中的 `invariant`/`assert` 构造“槽位填空”样本做 SFT。
  2. 直接挂接 `clarion-prove + Verus` 构造闭环环境，使用 **GRPO / RFT** 进行可验证奖励强化学习（Verus 验收通过 `+1`，报错信息作为下一轮多步修复上下文），专门强化模型对数组边界、取模算术、位运算与 `Seq`/`Set` 精化的多轮报错自愈能力。

---

## 四、 建议的首个原型落地切入点（Week 1–4 最小闭环）

为避免一次性摊子铺太大，建议按以下最小垂直切片依次点亮：

1. **切片 1（`clarion-guard` + `clarion-driver` 骨架）**：跑通 `cargo clarion check`，实现 Stage -1 `Cargo.lock` / `build.rs` / `proc-macro` 冻结门禁 + MIR 层 `PanicRisk`（显式 `.unwrap()` + 隐式越界/除零）与 `Freeze`（`read` vs `shared_mut`）检测。
2. **切片 2（`DefId` 效果传播 + `clarion-lens` 投影原型）**：实现 `Drop` 隐式效果追踪、宏展开后审计徽章，以及 CLI/HTML 版的 `Rust → Clarion` 单向审阅视图输出。
3. **切片 3（`clarion-prove` + 靶场 T1/T2 闭环）**：在 `BoundedVec` 与 `FixedRingBuf` 上跑通“槽位提取 → Kani 快速反例 → `clariond` 3B 模型填空 → Ghost-Only 校验 → Verus 验收 → `clarion.proofs.lock` 零模型复验”端到端闭环。
