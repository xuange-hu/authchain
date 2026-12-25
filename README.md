# authchain


[![ci](https://github.com/xuange-hu/authchain/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/authchain/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/authchain/releases/tag/v1)

**权限沿委托链传递时每一跳都可能被放大。authchain 用「委托深度 × scope 是否单调收窄」找出链上被扩权的那一跳。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd authchain
python -m pip install "authchain @ git+https://github.com/xuange-hu/authchain@v1"
python -m authchain --chain config/chain.json
python -m authchain --chain config/chain.json --format json
python -m authchain --chain config/chain.json --fail-on critical
```

第一条命令输出：

```text
authchain report
  scanned   : 4
  findings  : 3
  [critical] AC001 chain.json:2 scope widened along delegation
             evidence: admin->viewer added=['admin']
  [high    ] AC003 chain.json:1 cycle in delegation graph
             evidence: cycle detected in delegation graph
  [medium  ] AC004 chain.json:3 delegation without expiry
             evidence: viewer->admin expiry=null
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| AC001 | critical | a delegated hop grants more scope than its parent |
| AC002 | high | chain depth exceeds a safe ceiling |
| AC003 | high | authorization chain contains a cycle |
| AC004 | medium | delegated grant has no expiry |

## 设计要点

- Each edge declares parent scope and child scope; child scope must be a subset of parent scope.
- A widening is critical because delegation is supposed to constrain, never expand, authority.
- Cycles are detected from the from→to graph with a bounded DFS.
- Depth is measured as the longest simple path from any root; expiry is checked per edge.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026-12 AutoGPT CWE-862 + ITU 2026 委托授权治理：委托链上 scope 应当只减不增。与 rolegap(v8) 的单 handler 检查不同：这里审跨跳的 scope 单调性。

## 许可

MIT — xuange-hu
