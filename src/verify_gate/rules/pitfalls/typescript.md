# Starter Built-in TypeScript Rules (MIT Core)

> 免费核心自带 4 条通用 TypeScript/JS 高频 AI 偷懒检测规则；更多 React/Vue/Next/Node 深度规则可通过 `--rules-dir` 或 `.verify-gate.toml` 挂载。

## TS-0001 使用 any 或 as any 绕过类型检查

```yaml
id: TS-0001
stack: typescript
title: 新增代码显式使用 : any / as any 逃逸类型约束
severity: high
collected_at: 2026-12-26
review_by: 2027-12-26
symptom: AI 为消除编译报错直接写 as any 或 : any，导致运行时 undefined 崩溃。
trigger: 新增行包含 : any 或 as any。
root_cause: any 关闭了 TypeScript 类型推导与调用方契约校验。
fix: 改用 unknown + 类型守卫或明确接口定义。
review_check:
  - desc: 扫描显式 any 类型标注或强转
    pattern: '(?::\s*any\b|\bas\s+any\b|<any>)'
    look_for: 确认是否存在合法外部 untyped 边界说明；无理由使用即需替换为 unknown 或具体类型
```

## TS-0002 使用 @ts-ignore 或 @ts-nocheck 压制编译报错

```yaml
id: TS-0002
stack: typescript
title: 新增 @ts-ignore / @ts-nocheck 掩盖类型错误
severity: high
collected_at: 2026-12-26
review_by: 2027-12-26
symptom: 编译器报红被注释静默压制，类型不匹配问题被推迟到线上爆发。
trigger: 新增行包含 @ts-ignore 或 @ts-nocheck。
root_cause: @ts-ignore 无条件抑制整行错误且未来修复后也不会提醒删除。
fix: 修复底层类型定义；确需临时抑制时改用带说明的 @ts-expect-error。
review_check:
  - desc: 扫描 TypeScript 抑制注释
    pattern: '@ts-(?:ignore|nocheck)\b'
    look_for: 禁止在业务修改中用 @ts-ignore / @ts-nocheck 逃避编译失败
```

## TS-0003 空 catch 块静默吞掉异常

```yaml
id: TS-0003
stack: typescript
title: 空 catch 块静默吞掉异步或解析异常
severity: medium
collected_at: 2026-12-26
review_by: 2027-12-26
symptom: 请求失败或 JSON 解析异常后毫无日志，返回空结果导致隐蔽故障。
trigger: catch (...) {} 或 catch {} 语句块为空。
root_cause: 吞掉异常会切断调用链可观测性与上层重试/降级信号。
fix: 至少记录结构化错误日志或向上抛出带上下文的错误。
review_check:
  - desc: 扫描空 catch 代码块
    pattern: '\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}'
    look_for: 确认是否存在明确的忽略注释与兜底返回值；无注释空块需修复
```

## TS-0004 使用 eval 或 new Function 动态执行代码

```yaml
id: TS-0004
stack: typescript
title: 新增 eval() 或 new Function() 存在任意代码注入风险
severity: blocker
collected_at: 2026-12-26
review_by: 2027-12-26
symptom: 用户可控输入进入动态执行入口引发 XSS 或 RCE。
trigger: 代码中调用 eval( 或 new Function(。
root_cause: 动态求值绕过静态分析与 CSP 限制。
fix: 改用 JSON.parse、静态映射表或受限表达式解析器。
review_check:
  - desc: 扫描 eval 与 new Function 调用
    pattern: '(?:\beval\s*\(|\bnew\s+Function\s*\()'
    look_for: 业务源码中禁止直接引入动态代码执行入口
```
