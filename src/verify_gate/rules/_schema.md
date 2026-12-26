# 警示规则条目契约（Rule Schema）

每条规则写在 `pitfalls/<stack>.md`（或任意规则目录的 `<stack>.md`）中，以 `## <PREFIX>-<4位数字> <标题>` 开头，后接 YAML 块：

必填字段：
- `id`: `<PREFIX>-<4位数字>`（例如 `PY-0008`）
- `stack`: 技术栈名（例如 `python` / `react` / `springboot` / `agent`）
- `title`: 一句话描述问题现象
- `severity`: `blocker` | `high` | `medium` | `low`
- `review_check`: 列表，每项含 `desc`、`pattern`（正则，可空表示纯人工检查）、`look_for`（命中后需核实的条件）
