# 项目优化 TODO

## P0：安全与资源保护

- [x] 为 `/api/records` 增加认证和授权
  - [x] 支持 API Token（`-api-token`）
  - [ ] 管理接口默认仅监听回环地址，或使用独立管理端口
  - [x] 将 CORS 改为可配置来源（`-cors-origin`）
- [x] 限制入站请求体大小
  - [x] DNS POST 使用 `http.MaxBytesReader`
  - [x] API POST/PUT 使用请求体大小限制
  - [x] 限制 GET `dns` 参数长度
  - [ ] 限制记录数量、单个值长度和 TXT 总长度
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

## P1：配置与 DNS 数据正确性

- [ ] 统一校验配置文件和 API 写入的 DNS 记录
  - [ ] 校验支持的记录类型：A、AAAA、CNAME、TXT、MX
  - [ ] 校验域名格式
  - [ ] 校验 A/AAAA 地址
  - [ ] 校验 CNAME/MX 目标及 MX preference
  - [ ] 校验 TXT 长度、空值和记录数量
  - [ ] 校验 TTL 范围
  - [ ] 拒绝重复或无效值
  - [ ] 配置加载和 API 写入共用 `validateDNSRecord`
- [ ] 修复配置加载失败时的静默 fail-open 行为
  - [ ] `-hijack=true` 时配置不存在或解析失败应终止启动，或提供严格模式
  - [ ] 增加配置就绪状态
  - [ ] 区分 `/healthz`（进程存活）和 `/readyz`（服务就绪）
- [ ] 明确 CNAME 处理语义
  - [ ] 决定是否允许 A/AAAA 查询命中本地 CNAME
  - [ ] 如继续解析 CNAME 目标，增加最大链长和循环检测
  - [ ] 增加 CNAME 查询行为测试
- [ ] 正确处理 DNS Question
  - [ ] 空 Question 返回 `FORMERR`
  - [ ] 多 Question 明确拒绝或完整处理
  - [ ] 增加对应测试
- [ ] 处理本地记录存在但所有值非法的情况
  - [ ] 优先在写入阶段拒绝非法记录
  - [ ] 构造响应后没有有效 Answer 时返回明确错误或回退上游

## P1：并发与状态一致性

- [ ] 让 PUT 替换操作原子化
  - [ ] 增加单次持有写锁的 `ReplaceRecord` 方法
  - [ ] 避免“删除旧记录”和“添加新记录”之间的短暂空窗
- [ ] 避免 `GetRecords` 返回内部 slice
  - [ ] 返回 `DNSRecord` 和 `Values` 的深拷贝
  - [ ] 增加并发读写测试
- [ ] 缩短列表接口持锁时间
  - [ ] 锁内只构造记录快照
  - [ ] 释放锁后再排序和编码 JSON
- [ ] 优化配置加载锁粒度
  - [ ] 锁外读取和解析配置
  - [ ] 构造完成后一次性替换 records map 和上游配置
- [ ] 将二进制 DNS 请求改用 `bytes.NewReader`
  - [ ] 避免 `string(dnsQuery)` 产生额外内存分配

## P2：性能与可观测性

- [ ] 增加内存缓存层
  - [ ] 支持 TTL 过期
  - [ ] 限制最大条目数
  - [ ] 记录变更时清理相关缓存
  - [ ] 谨慎处理 NXDOMAIN 和其他失败响应缓存
- [ ] 使 HTTP `Cache-Control` 与 DNS TTL 一致
  - [ ] 根据响应中适用的最小 TTL 生成缓存时间
  - [ ] 为负响应采用保守缓存策略
- [ ] 增加 metrics
  - [ ] 总请求数、本地命中数、上游转发数
  - [ ] 上游失败数和请求延迟
  - [ ] DNS 类型分布和 API 修改次数
- [ ] 改进日志
  - [ ] 支持日志级别
  - [ ] 支持结构化 JSON 日志
  - [ ] 提供查询日志开关、采样或域名脱敏

## 工程化与部署

- [ ] 增加 CI
  - [ ] `go test ./...`
  - [ ] `go test -race ./...`
  - [ ] `go vet ./...`
- [ ] 补充测试
  - [ ] 超大请求体
  - [ ] 上游超时和请求取消
  - [ ] 超大上游响应
  - [ ] 非法记录输入
  - [ ] 空 Question 和多 Question
  - [ ] API 认证和权限
  - [ ] 并发读写和原子替换
  - [ ] Fuzz testing
- [ ] 改进 Docker 镜像
  - [ ] 固定 Alpine 版本或 digest，不使用 `alpine:latest`
  - [ ] 使用非 root 用户运行
  - [ ] 增加容器 `HEALTHCHECK`
  - [ ] 考虑只读根文件系统和删除不必要 capability
- [ ] 修正文档中的 DoH 使用示例
  - [ ] 不再展示普通 `dig` 直接访问 HTTP DoH 的不可运行用法
  - [ ] 优先提供可运行的 curl、Python 或 Go 示例
- [ ] 调整 README 的 “Production Ready” 表述，或先补齐认证、限流、资源限制和服务生命周期管理

## 推荐实施顺序

1. 管理 API 鉴权和 CORS 限制
2. 请求体与上游响应大小限制
3. 上下游超时、HTTP Server 超时和优雅关闭
4. 配置加载失败策略
5. 统一 DNS 记录校验
6. CNAME、空 Question、多 Question 等 DNS 语义修复
7. 原子替换、深拷贝和锁粒度优化
8. CI、race/fuzz 测试和 Docker 加固
9. Metrics、缓存和结构化日志
