# Starter Built-in Python Rules (MIT Core)

> 免费核心自带 4 条通用 Python 高频静态检查规则；更多领域规则可通过 `--rules-dir` 或 `VGATE_RULES_DIRS` 挂载。

## PY-0008 函数默认参数用可变对象，跨调用共享同一实例

```yaml
id: PY-0008
stack: python
title: def f(acc=[]) 的可变默认参数跨调用共享，状态在函数签名里持续累积
severity: high
collected_at: 2026-10-03
review_by: 2027-10-03
symptom: 函数多次调用间结果互相污染，单测单独跑绿、串行跑多个用例就红。
trigger: def f(x, acc=[]) / def g(cfg={}) 形式，且函数体对该默认对象做修改。
root_cause: Python 默认值在函数定义时求值一次并绑定在函数对象上。
fix: 默认值用 None 哨兵，函数体内初始化新对象。
review_check:
  - desc: 扫描可变默认参数
    pattern: 'def\s+\w+\s*\([^)]*=\s*(\[\s*\]|\{\s*\}|set\s*\(\s*\)|dict\s*\(\s*\)|list\s*\(\s*\))'
    look_for: 函数体内是否对该参数做 append/update/赋值等修改；只读使用可放行
```

## PY-0009 裸 except 或 except: pass 吞掉一切异常

```yaml
id: PY-0009
stack: python
title: 裸 except（或 except Exception: pass）吞掉全部异常，故障静默且连 KeyboardInterrupt 一起捕
severity: medium
collected_at: 2026-10-03
review_by: 2027-10-03
symptom: 任务失败但日志干净，退出码为 0，真实错误被吞掉。
trigger: except: 裸捕获，或 except Exception: pass（无日志无重抛）。
root_cause: 裸 except 等价于 except BaseException，静默消灭错误现场。
fix: 捕获具体异常类型；必须兜底时记录完整堆栈再决定吞或抛。
review_check:
  - desc: 扫描裸 except 与静默吞异常
    pattern: 'except\s*\:|except\s+Exception\s*:\s*(pass|\.\.\.)?\s*$'
    look_for: 是否捕获具体异常类型；pass 分支是否有日志与理由注释；裸 except 一律候选
```

## PY-0010 requests/httpx 调用不传 timeout，默认无限等待

```yaml
id: PY-0010
stack: python
title: HTTP 调用不传 timeout（requests 默认永不超时），对端 hang 住任务就挂死
severity: high
collected_at: 2026-10-03
review_by: 2027-10-03
symptom: 外部 HTTP 请求在网络半开时永远卡死，线程/协程不释放。
trigger: requests.get/post 或 httpx 调用未传 timeout 参数。
root_cause: requests 默认 timeout=None 即永不超时。
fix: 每个 HTTP 调用显式传入 timeout=(connect, read) 或合理超时值。
review_check:
  - desc: 扫描 HTTP 调用的 timeout 参数
    pattern: 'requests\.(get|post|put|delete|head)\s*\(|httpx\.(get|post|stream)|\.request\s*\('
    look_for: 同一行或跨行参数列表中是否显式传入 timeout=；缺失即违规
```

## PY-0011 子进程未显式隔离 stdin，在 stdio/MCP 守护中挂死

```yaml
id: PY-0011
stack: python
title: 子进程未显式隔离 stdin，在 stdio/MCP 守护中挂死
severity: high
collected_at: 2026-12-22
review_by: 2027-12-22
symptom: 在 MCP stdio server 或后台守护进程中执行外部子进程时永久挂起。
trigger: 调用 subprocess.run / Popen / call / check_output 时未传 stdin=subprocess.DEVNULL 或 input=。
root_cause: 子进程继承父进程 stdin 管道句柄，抢占或等待 EOF 造成死锁。
fix: 无需交互输入的 subprocess 调用一律显式传入 stdin=subprocess.DEVNULL。
review_check:
  - desc: 扫描未显式隔离 stdin 的 subprocess 调用
    pattern: 'subprocess\.(run|Popen|call|check_output|check_call)\s*\((?![^)]*\b(?:stdin|input)\s*=)'
    look_for: stdio 服务/MCP/后台执行器中是否显式传入 stdin=subprocess.DEVNULL 或 input=
```
