# 警示规则条目契约（Rule Schema）

`verify-gate` 的内置规则与外部 Pro / 团队规则包共用同一套纯 Markdown + YAML 格式，放在 `<rules_dir>/pitfalls/<stack>.md`（或 `<rules_dir>/<stack>.md`）中即可通过 `--rules-dir` 或 `.verify-gate.toml` 自动加载。

## 必填字段

每条规则以二级标题 `## <PREFIX>-<4位数字> <标题>` 开头，紧跟 YAML 代码块：

| 字段 | 必填 | 说明 |
|---|---|---|
| `id` | 是 | `<PREFIX>-<4位数字>`，例如 `PY-0008`、`TS-0001`、`TEAM-0001` |
| `stack` | 是 | 技术栈标识：`python` / `typescript` / `react` / `vue3` / `springboot` / `mysql` / `redis` / `agent` |
| `title` | 是 | 一句话描述风险现象 |
| `severity` | 是 | `blocker`（阻断退出码 1）/ `high` / `medium` / `low` |
| `review_check` | 是 | 列表，每项包含 `desc`、`pattern`（正则，留空表示纯人工核查）、`look_for`（命中后需核实的条件） |

## 快速自定义一条规则

1. 新建 `./my-rules/pitfalls/python.md`：

```markdown
## TEAM-0001 禁止在业务模块使用 print 调试输出

```yaml
id: TEAM-0001
stack: python
title: 业务模块残留 print() 调用，请改用结构化 logger
severity: high
review_check:
  - desc: 检测新增行中的 print( 调用
    pattern: '\bprint\s*\('
    look_for: 确认是否为 CLI 输出层；业务服务模块应改用 logging
```
```

2. 校验规则语法与正则合法性：

```bash
verify-gate rules check --rules-dir ./my-rules
```

3. 运行门禁（命令行或写入项目根目录 `.verify-gate.toml`）：

```bash
verify-gate review --root . --mode working --rules-dir ./my-rules --strict
```
