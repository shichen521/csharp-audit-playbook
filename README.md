# C# / ASP.NET 代码审计清单（可落地版）

> 定位：给审计员一份"先扫什么、扫完人工复核什么"的清单，不替代 CodeQL/Semgrep 扫描，也不替代对业务逻辑的理解。
> 配套规则：https://github.com/shichen521/semgrep-csharp-rules（6 条已测试的 Semgrep 规则：TLS 证书校验绕过、请求校验关闭、BinaryFormatter 反序列化、MD5/SHA1、硬编码凭据、Cookie 标志）。

## 0. 使用方式

1. 先跑自动化：Semgrep（本仓配套规则）+ 依赖/密钥扫描；
2. 按下面清单逐项人工复核**命中点与未命中但高危的模式**；
3. 每个结论都要能落到"文件:行 + 触发条件 + 影响 + 修复"。

## 1. 输入校验（ASP.NET MVC / WebForms）

| 检查点 | 危险写法 | 为什么危险 | 复核方法 |
|---|---|---|---|
| 请求校验被关闭 | `[ValidateInput(false)]`、`Page.ValidateRequest = false` | 关闭框架的 XSS/请求注入防护，原始输入直达 View/DB | 全仓搜 `ValidateInput`、`ValidateRequest`、`AllowHtml`；核对是否对**用户可控**入口生效 |
| 模型绑定过度 | `[Bind(Include=...)]` 缺失 / `UpdateModel` 全量绑定 | 覆盖非预期字段（如 `IsAdmin`） | 看 `Bind` 白名单、DTO 与领域模型是否分离 |
| 手动拼接 SQL | `"SELECT ... WHERE name='" + name + "'"` | SQL 注入 | 搜 `ExecuteSqlRaw`、`SqlCommand` 拼接；确认参数化 |

> 自动化边界：Semgrep 的 C# 规则能匹配特性构造参数 `[ValidateInput(false)]` 与 `ValidateRequest = false`（规则测试用例覆盖两种写法）；但 `[Bind]` 白名单、模型 DTO 与领域模型混用等结构性风险，仍需人工读代码。

## 2. 传输安全（TLS 校验）

| 检查点 | 危险写法 | 影响 |
|---|---|---|
| 证书校验回调恒真 | `ServerCertificateCustomValidationCallback = (a,b,c,d) => true` | 中间人可解密/篡改流量 |
| 全局回调 | `ServicePointManager.ServerCertificateValidationCallback += (s,c,ch,e) => true` | 进程内所有 HTTPS 失效 |
| 校验结果被忽略 | 回调返回 `e.Chain != null || true` 之类恒真表达式 | 同上 |

复核要点：搜 `ServerCertificateValidationCallback`；逐个确认回调体是否在任何路径返回 `false`；注意 `HttpClientHandler` 与 `ServicePointManager` 两种入口。

## 3. 反序列化

| 检查点 | 危险写法 | 影响 |
|---|---|---|
| BinaryFormatter | `new BinaryFormatter().Deserialize(stream)` | 反序列化 RCE |
| JSON 类型处理 | `TypeNameHandling.All/Objects/Auto`（Newtonsoft） | 类型混淆 → 实例化任意类型 |
| ViewState 未签名 | `enableViewStateMac="false"` | ViewState 反序列化攻击 |
| .NET 格式化器 | `LosFormatter`、`ObjectStateFormatter` | 同 BinaryFormatter |

复核要点：搜 `BinaryFormatter`、`TypeNameHandling`、`LosFormatter`、`ObjectStateFormatter`；确认输入是否来自网络/租户；升级到 `System.Text.Json` 或明确类型白名单。

## 4. 认证与授权

| 检查点 | 危险写法 | 影响 |
|---|---|---|
| 控制器/方法缺授权 | 有 `[Authorize]` 的 Controller 里出现 `[AllowAnonymous]` 的敏感 action | 未授权访问 |
| 只在前端校验 | 菜单隐藏但接口无权限判断 | 越权 |
| JWT 验证不严 | `ValidateIssuer=false`、`ValidateAudience=false`、固定的 `IssuerSigningKey` | 伪造令牌 |
| 直接对象引用 | `GetOrder(id)` 不校验归属 | IDOR |

复核要点：列出所有 `[AllowAnonymous]` 与无 `[Authorize]` 的 public action；对每个"按 id 取数据"的接口核对归属校验；检查 JWT 参数来自配置而非硬编码。

## 5. 密钥与凭据

| 检查点 | 危险写法 | 影响 |
|---|---|---|
| 硬编码凭据 | `password = "..."`、连接串含 `pwd=` | 凭据泄露 |
| 弱加密/随机 | `new Random()` 生成令牌；`MD5`/`SHA1` 存密码 | 可预测/可碰撞 |
| 配置中的明文密钥 | `appsettings.json` 里 JWT key、云 AK/SK | 仓库泄露即失守 |

复核要点：全仓搜 `connectionString`、`password`、`secret`、`apikey`；确认 `.gitignore`；对令牌生成核对 `RandomNumberGenerator`。

## 6. 日志与错误处理

| 检查点 | 危险写法 | 影响 |
|---|---|---|
| 异常信息直出 | `catch { return Content(ex.Message); }` | 泄露堆栈/路径/库版本 |
| 日志注入 | 把用户输入直接拼进日志行 | 伪造日志、污染审计 |
| 敏感数据入日志 | 记录密码/令牌/完整信用卡号 | 合规与泄露 |

## 7. 输出编码（XSS）

| 检查点 | 危险写法 | 影响 |
|---|---|---|
| 手工拼接 HTML | `"<div>" + userInput + "</div>"` | 存储型/反射型 XSS |
| `Html.Raw` 包用户输入 | `@Html.Raw(Model.Bio)` | XSS |
| 关闭编码 | `<%= %>` 直出（WebForms） | XSS |

## 8. 清单之外：必须看业务逻辑

自动化规则只能覆盖"已知危险 API"。以下必须人工读代码：

- 金额/权限/状态机（能否绕过校验步骤、并发重放）；
- 文件上传（类型白名单、路径穿越、存储位置是否可执行）；
- 多租户边界（查询是否带 tenant 过滤）；
- 第三方回调（签名校验、时效、幂等）。

## 9. 本清单的边界

- 基于 ASP.NET（Framework 与 Core 混合）常见模式，不覆盖所有框架/语言版本；
- 规则是启发式：命中要人工确认，未命中也可能是漏洞（如动态拼接的 API 名）；
- 不含任何特定客户的代码或数据；示例写法为公开文档与合成样本。

## License

MIT
