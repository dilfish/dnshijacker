# 项目优化 TODO

## P0：安全与资源保护

- [x] 为 `/api/records` 增加认证和授权
  - [x] 支持 API Token（`-api-token`）
  - [x] 管理接口独立监听 `127.0.0.1:8081`；非回环地址要求 Token，可通过 `-admin-address=""` 关闭
  - [x] 将 CORS 改为可配置来源（`-cors-origin`）
- [x] 限制入站请求体大小
  - [x] DNS POST 使用 `http.MaxBytesReader`
  - [x] API POST/PUT 使用请求体大小限制
  - [x] 限制 GET `dns` 参数长度
  - [x] 限制记录数量、单个值长度和 TXT 总长度
- [x] 限制上游 DNS 响应大小
  - [x] 使用 `io.LimitReader`
  - [x] 限制错误响应体读取大小
- [x] 为上下游请求设置超时
  - [x] 在 `DNSHijacker` 中复用带超时的 HTTP Client
  - [x] 使用入站请求的 `context.Context` 取消上游请求
  - [x] 设置整体请求超时
- [x] 使用显式 `http.Server`
  - [x] 配置 `ReadHeaderTimeout`、`ReadTimeout`、`WriteTimeout`、`IdleTimeout`
  - [x] 支持 SIGINT/SIGTERM 和优雅关闭
- [x] 增加 DNS 请求并发和速率保护
  - [x] `-max-concurrent` 默认 256，设为 0 禁用；全局并发满时立即返回 429 和 `Retry-After: 1`
  - [x] `-rate-limit` 默认每客户端 IP 每秒 100，`-rate-burst` 默认 200；两者为 0 时禁用
  - [x] 只限制 `/dns-query` GET/POST，不限制 OPTIONS、健康检查和管理 API
  - [x] 按 TCP `RemoteAddr` 识别客户端，不信任 `X-Forwarded-For`
- [x] 加固管理 API Token 来源
  - [x] 支持 `DNSHIJACKER_API_TOKEN`、`-api-token-file` 和兼容参数 `-api-token`，多来源冲突启动失败
  - [x] 对命令行 token 的进程参数泄漏风险给出警告
  - [x] Token 文件最多读取 64 KiB，token 最多 4096 字节，并移除常规末尾换行
  - [x] 非 loopback 管理地址仍要求最终 token

## P1：配置与 DNS 数据正确性

- [x] 提供显式配置导出 API
  - [x] 管理端口 `GET /api/config` 导出当前上游地址和完整记录快照
  - [x] 导出结果确定性排序、保留每条记录的 TTL，不自动写磁盘
- [x] 扩展 DNS 记录类型
  - [x] 支持 NS、PTR、SRV、CAA
  - [x] 支持 HTTPS、SVCB 标准 RDATA 文本
- [x] 统一校验配置文件和 API 写入的 DNS 记录
  - [x] 校验支持的记录类型：A、AAAA、CNAME、TXT、MX、NS、PTR、SRV、CAA、HTTPS、SVCB
  - [x] 校验域名格式
  - [x] 校验 A/AAAA 地址
  - [x] 校验 CNAME/MX 目标及 MX preference
  - [x] 校验 TXT 长度、空值和记录数量（空 TXT 是合法记录，保留支持）
  - [x] 校验 TTL 范围
  - [x] 拒绝重复或无效值
  - [x] 配置加载和 API 写入共用 `validateDNSRecord`
- [x] 修复配置加载失败时的静默 fail-open 行为
  - [x] `-hijack=true` 时配置不存在或解析失败终止启动
  - [x] 增加配置就绪状态
  - [x] 区分 `/healthz`（进程存活）和 `/readyz`（初始化完成，不探测上游）
- [x] 明确 CNAME 处理语义
  - [x] A/AAAA 等查询允许命中本地 CNAME
  - [x] 本地目标继续解析；最多 16 个别名，循环返回 SERVFAIL；外部目标仅返回别名链
  - [x] 增加 CNAME 查询行为测试
- [x] 正确处理 DNS Question
  - [x] 空 Question 返回 `FORMERR`
  - [x] 多 Question 返回 `FORMERR`
  - [x] 增加对应测试
- [x] 严格执行 RFC 8484 HTTP 语义
  - [x] POST 仅接受 `application/dns-message`（允许媒体类型参数）
  - [x] GET 要求恰好一个 `dns` 参数，且为 raw、无 padding 的 base64url
  - [x] 不支持的方法返回 405 和 `Allow`，响应增加 `X-Content-Type-Options: nosniff`
  - [x] 校验上游 200 响应的 Content-Type、QR、ID 和 Question count/name/type/class
  - [x] 异常上游响应统一返回通用 500
- [x] 处理本地记录存在但所有值非法的情况
  - [x] 在写入阶段拒绝非法记录
  - [x] 构造响应后没有有效 Answer 时返回 SERVFAIL

## P1：并发与状态一致性

- [x] 按职责拆分原单体 `hijack.go`
  - [x] 分离核心状态、DoH handler、上游客户端、记录 API 和 DNS 响应构造
- [x] 让 PUT 替换操作原子化
  - [x] 增加单次持有写锁的 `ReplaceRecord` 方法
  - [x] 避免“删除旧记录”和“添加新记录”之间的短暂空窗
- [x] 避免 `GetRecords` 返回内部 slice
  - [x] 返回 `DNSRecord` 和 `Values` 的深拷贝
  - [x] 增加并发读写测试
- [x] 缩短列表接口持锁时间
  - [x] 锁内只构造记录快照
  - [x] 释放锁后再排序和编码 JSON
- [x] 优化配置加载锁粒度
  - [x] 锁外读取和解析配置
  - [x] 构造完成后一次性替换 records map 和上游配置
- [x] 将二进制 DNS 请求改用 `bytes.NewReader`
  - [x] 避免 `string(dnsQuery)` 产生额外内存分配

## P2：性能与可观测性

- [x] 使 HTTP `Cache-Control` 与 DNS TTL 一致
  - [x] 根据响应中适用的最小 TTL 生成缓存时间，忽略 OPT，上游 Age 折减 TTL
  - [x] 负响应、错误、截断、空答案和零 TTL 使用 `no-store`
- [x] 改进日志
  - [x] 支持 debug/info/warn/error 日志级别
  - [x] 支持 text/json 格式，使用标准库 slog
  - [x] 查询日志默认关闭，可按每 N 次采样；域名默认不记录，可显式开启
  - [x] API 变更日志不输出域名和记录内容

## 工程化与部署

- [x] 增加 CI
  - [x] `go test ./...`
  - [x] `go test -race ./...`
  - [x] `go vet ./...`
- [x] 补充测试
  - [x] 超大请求体
  - [x] 上游超时和请求取消
  - [x] 超大上游响应
  - [x] 非法记录输入
  - [x] 空 Question 和多 Question
  - [x] API 认证和权限
  - [x] 并发读写和原子替换
  - [x] Fuzz testing（DNS wire 解析和 DoH GET 解码；CI 限时运行）
- [x] 修正文档中的 DoH 使用示例
  - [x] 不再展示普通 `dig` 直接访问 HTTP DoH 的不可运行用法
  - [x] 提供可运行的 curl/Python 示例，并补充依赖、超时和错误处理
- [x] 调整 README 的 “Production Ready” 表述为受控环境适用，并说明管理端口及访问控制要求

## 推荐实施顺序

1. 管理 API 鉴权和 CORS 限制
2. 请求体与上游响应大小限制
3. 上下游超时、HTTP Server 超时和优雅关闭
4. 配置加载失败策略
5. 统一 DNS 记录校验
6. CNAME、空 Question、多 Question 等 DNS 语义修复
7. 原子替换、深拷贝和锁粒度优化
8. CI、race/fuzz 测试
9. 文档示例和结构化日志

## 按用户要求不实施

- Docker 加固：固定基础镜像版本、非 root 用户、HEALTHCHECK、只读文件系统和 capability 配置。
- Metrics：请求数、命中数、上游失败与延迟、DNS 类型分布和 API 修改次数。
- 内存缓存：TTL 过期、容量限制、记录变更失效、负响应缓存策略。已完成的 HTTP Cache-Control 行为保留。
