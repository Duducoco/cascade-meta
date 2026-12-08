# 在 PreCov-Lab 上运行 Cascade

此入口用 VCS 运行 Rocket、E603（E630 构建目标）、VexRiscv GenFull 和 openC910。默认生成 M 态 RV32IM/RV64IM 整数用例。运行器要求测试台实际收到结束写入和完整的签名，并按 Cascade 的规则将稳定寄存器与 Spike 比对。

## ISA 定向测试

```sh
tmp/precov-venv/bin/python -m precov_adapter all --isa-test --coverage
```

该入口需要 RISC-V GNU 工具链。Rocket、E603 和 openC910 运行标准 F/D 加法与浮点状态标志检查、C 扩展的算术与跳转，以及裸地址模式下的 M→S 和 M→U 切换。测试检查 S 态和 U 态执行 `ecall` 时的原因码，并在 M 态输出签名。Spike 与 VCS 都要符合定向用例的寄存器预期。GenFull 当前配置为 RV32IM、M 态，此扩展用例在 `result.json` 中记录为 `skip`。

保留生成的汇编、ELF、Spike 日志和签名比对结果。`--generate-only` 可仅运行组装和 Spike 校验。默认 seed 入口继续使用原有的 M 态整数配置。

## ISA 随机批量回归

```sh
tmp/precov-venv/bin/python -m precov_adapter all --isa-random --seed 1 --seed 5 --seed 8 --coverage --output tmp/isa-batch
tmp/precov-venv/bin/python -m precov_adapter all --resume tmp/isa-batch
```

`--isa-random` 为 Rocket、E603 和 openC910 按 seed 生成浮点加减乘及其操作数、压缩算术与分支或跳转，以及 S/U 态测试顺序和计算结果。用例沿用有界 ISA 功能模板，每个 seed 都检查标准 `ecall` 原因码，并由 Spike 独立校验整数签名。GenFull 按 RV32IM、M 态运行 Cascade 整数生成器。

每个 DUT 共用一个 VCS 构建与点表。批次记录生成模式，续跑自动恢复该模式，并在全部 seed 通过后合并位图。

## Cascade 上游随机生成

```sh
tmp/precov-venv/bin/python -m precov_adapter all --upstream-random --seed 1 --seed 5 --seed 8 --coverage --output tmp/upstream-batch
tmp/precov-venv/bin/python -m precov_adapter all --resume tmp/upstream-batch
```

`--upstream-random` 调用 Cascade 上游生成器按 seed 选择指令和基本块。Rocket、E603 和 openC910 使用 M 态 RV64IMFDC，启用 F/D 和上游支持的压缩编码。GenFull 使用 M 态 RV32IM。生成器使用 64 KiB 测试内存，基本块上限参数为 5，随机指令上限参数为 32。

VCS 按位比对 Spike 给出的稳定整数寄存器和用例初始化的浮点寄存器。`result.json` 记录实际生成 ISA、浮点预期值 `expected_fp`、观测值 `observed_fp` 和签名差异。`--generate-only` 保留 ELF 和 Spike 参考值。多 seed 覆盖率批次使用同一个 VCS 构建，续跑自动识别 `upstream-random` 并复用通过的 seed。

## Cascade 上游多特权态

```sh
tmp/precov-venv/bin/python -m precov_adapter all --upstream-privileged --seed 6 --seed 16 --coverage --output tmp/privileged-batch
tmp/precov-venv/bin/python -m precov_adapter all --resume tmp/privileged-batch
```

`--upstream-privileged` 在 Rocket、E603 和 openC910 上启用 Cascade 上游 M/S/U 状态机。它使用裸地址模式，PMP 将 S/U 态访存限制在 64 KiB 测试内存。该配置关闭异常委托，生成标准 S/U 态 `ecall`，并在 M 态写出签名。生成器的基本块上限参数为 12，随机指令上限参数为 128。GenFull 按 RV32IM／M 态运行。

`spike_privilege_trace` 记录 Spike 在各基本块入口核验的特权态。进入 S 或 U 由 seed 决定。上面的两个 seed 分别覆盖 S 态和 U 态。VCS 与 Spike 比对整数、浮点签名及最后一次陷阱的 `mcause`。结果中的 `expected_mcause` 和 `observed_mcause` 分别表示 Spike 参考值和 VCS 观测值。

## Cascade 上游异常委托

```sh
tmp/precov-venv/bin/python -m precov_adapter all --upstream-delegation --seed 11 --seed 14 --coverage --output tmp/delegation-batch
tmp/precov-venv/bin/python -m precov_adapter all --resume tmp/delegation-batch
```

Rocket、E603 和 openC910 在裸地址模式下设置 `medeleg[8]`，将 U 态 `ecall` 委托给 S 态。Cascade 按 seed 生成 `sret` 和 `ecall` 等控制转移，使用 64 KiB 测试内存，基本块和随机指令的上限参数分别是 24 和 256。GenFull 使用 RV32IM/M 配置。

seed `14` 覆盖 `sret` 的 S→U 切换、`ecall` 的 U→S 委托，以及 S→M 返回。seed `11` 经 M→U 进入委托路径。Spike 核验各基本块入口的特权态，VCS 比对 `mcause`、`scause` 与整数和浮点寄存器签名。通过的用例可复用覆盖率位图。

E603 的 `mret` 可恢复旧的 `mcause`，因此特权态回归按顺序比对 VCS 提交的机器态陷阱原因和 Spike 特权态轨迹推导出的原因。`observed_mcause` 记录最后一次提交的机器态陷阱原因，`final_mcause` 记录 ELF 末尾读到的原始 CSR。seed `16` 的陷阱原因是 `9`，末尾 CSR 恢复为 `0`，`scause` 为 `8`。

E603 特权态批次首次从旧检查点续跑时使用 `vcs-trap-trace/` 重新构建和采集。后续续跑复用该构建和通过的覆盖率位图。

在 `baselines/cascade-meta` 中运行以下命令。需要 VCS、支持 `--debug-cmd` 的 Spike，以及 Python 3.9 或更高版本。Rocket 还需要 Spike 安装目录下的 FESVR 头文件和 `lib/libfesvr.a`。

```sh
uv venv --python 3.11 tmp/precov-venv
uv pip install --python tmp/precov-venv/bin/python -r precov_adapter/requirements.txt
tmp/precov-venv/bin/python -m precov_adapter all --smoke
tmp/precov-venv/bin/python -m precov_adapter all --seed 1
```

也可指定 `rocket`、`e603`、`vexriscv` 或 `c910`。`--smoke` 运行确定性的装载、访存、分支和签名测试。`--generate-only` 保留 ELF 和参考值，跳过 VCS。`--output` 可指定产物路径，默认在 `tmp/precov/` 下为每个用例建立独立目录。目录包含 ELF、构建日志、仿真日志和寄存器比对结果。

Rocket 默认读取 `dv/out/builds/rocket/rtl`，可用 `ROCKET_VCS_RTL` 覆盖。`SPIKE_ROOT` 可覆盖从 `spike` 可执行文件推导出的 FESVR 安装目录。GenFull 使用工作区生成的 Verilog，可通过 `PRECOV_VEX_RTL` 指定。E603 和 C910 从工作区读取 RTL 和测试台，编译产物与仿真文件写入 Cascade 的用例目录。

## VCS 覆盖率

```sh
tmp/precov-venv/bin/python -m precov_adapter all --seed 1 --coverage
```

`--coverage` 在编译和仿真时启用 VCS 的 line、branch、condition、toggle 和 FSM 指标。收到停止写入并通过寄存器比对后，入口用工作区的 VCS 点表工具导出 `points.xz` 和 `hits.bin`，并在 `result.json` 中记录构建 ID、点数和命中数。原始 `coverage.vdb` 和导出日志保存在同一目录。`--smoke --coverage` 可用于验证定向用例的采集路径。

重复传入 `--seed` 可运行一批固定种子的用例。每个 DUT 在批次内编译一次，复用 `vcs/` 下的 `simv`、`coverage.vdb` 和 `points.xz`。每个 seed 有独立的 `seed-<seed>/` 目录和 VDB 测试名。

```sh
tmp/precov-venv/bin/python -m precov_adapter all --seed 1 --seed 2 --coverage
```

全部用例通过后，入口对同一构建的 `hits.bin` 逐位取并集，生成 `merged-hits.bin`。`batch.json` 记录逐例状态和合并覆盖率。若某个 seed 失败，同一 DUT 仍执行剩余 seed，批次返回失败并保留逐例产物。点表和位图通过构建 ID 配对。

## 断点续跑

启动时输出各 DUT 的批次目录。续跑单个 DUT 时传入该目录。续跑 `all` 时传入包含这些目录的原始输出目录，每个 DUT 在该目录下应至多有一个批次。

```sh
tmp/precov-venv/bin/python -m precov_adapter vexriscv --resume tmp/precov/vexriscv-BATCH
tmp/precov-venv/bin/python -m precov_adapter all --resume tmp/precov/MY-OUTPUT
```

`checkpoint.json` 记录原始 seed 列表、周期上限和成功构建的 `simv` 哈希。续跑核对构建及覆盖率点表，跳过已有通过记录和有效位图的 seed。其余 seed 使用同一 `simv` 重试，并使用新的 VDB 测试名。旧运行目录保留为 `seed-<seed>.previous-*`。全部用例通过后重新合并位图。可以用 `--max-cycles` 覆盖保存的周期上限。支持已有 `batch.json` 的旧批次。旧批次若在生成 `batch.json` 前中断，需重复传入原始 `--seed` 值。

## 收敛实验追加 seed 批次

新的 seed 集合不能作为 `--resume` 传给旧 batch，因为 `--resume` 要求 seed 列表与原 checkpoint 完全一致。可以为新增 seed 建立新的 native batch，同时复用旧 batch 中经过哈希校验的 VCS 构建，并把新逐例回执追加到已有收敛目录：

```sh
PRECOV_CONVERGENCE=1 \
PRECOV_CONVERGENCE_ROOT=/absolute/path/to/experiment \
PRECOV_CONVERGENCE_RUN=/absolute/path/to/experiment/runs/rocket/cascade/seed-811 \
tmp/precov-venv/bin/python -m precov_adapter rocket \
  --upstream-random --coverage --output /absolute/path/to/new-native-batch \
  --reuse-build-from /absolute/path/to/old-native-batch \
  --seed 812000 --seed 812001
```

`--reuse-build-from` 只接受同 DUT、同生成 recipe、帶 coverage checkpoint 且 VDB 點表有效的 batch。新 native batch 保留獨立輸出；每個新 seed 的收斂回執則由 `PRECOV_CONVERGENCE_RUN` 寫入原 run 的下一個連續序號。每個 DUT 應單獨呼叫一次此入口，並為其提供對應舊 batch 目錄。

## 生成与离线回填 `.S` 汇编

`precov_adapter` 在实时生成用例（`--smoke`、默认整数、`--isa-test`、`--isa-random`、`--upstream-random`、`--upstream-privileged`、`--upstream-delegation`）时，会在每个用例目录内与 `.elf` 同级自动写出同名 `.S` 文件（如 `rtl65536_precov-rocket_811000_5.S`），并在 `result.json` 中记录 `asm` 与 `assembly_sha256`。

对已完成的旧批次目录，无需重跑 Spike，可直接通过 `--emit-asm` 从已有 `.elf` 与 `seed` 逐槽校验并无损回填等价 `.S` 文件（不修改任何既有 `.elf`、`hits.bin`、`result.json` 或回执）：

```sh
tmp/precov-venv/bin/python -m precov_adapter all --emit-asm /path/to/cascade-runs --jobs 8
```
