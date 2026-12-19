# DNS Hijacker API 文档

本文档描述了 DNSHijacker 的 HTTP API 端点，用于管理 DNS 记录（CRUD 操作）。

管理 listener 还提供 `GET /api/config`，用于下载当前内存配置快照。该操作不会写入服务器文件系统；启用 Bearer Token 时使用与 `/api/records` 相同的鉴权。

## 概述

API 端点为 `/api/records`，仅注册在独立的管理 listener 上，默认地址为 `127.0.0.1:8081`；DNS listener 不注册此端点。管理 listener 可通过 `-admin-address ""` 关闭。API 与 `-hijack` 开关无关：管理 listener 启用时，即使关闭劫持也可以查看和预置记录（关闭劫持时这些记录不影响查询结果）。支持以下操作：

- **GET** - 查询 DNS 记录
- **POST** - 添加 DNS 记录
- **PUT** - 覆盖 DNS 记录
- **DELETE** - 删除 DNS 记录

## 启动服务器

```bash
./dnshijacker                 # -hijack 默认为 true
./dnshijacker -port :9999     # 只更改 DNS 和健康检查端口，管理端口仍为 8081
./dnshijacker -admin-address 127.0.0.1:9998 # 更改管理地址
./dnshijacker -admin-address "" # 关闭管理 listener
```

DNS 和健康检查默认在 `:8080` 监听，API 端点默认为 `http://127.0.0.1:8081/api/records`。所有启用的 listener 成功绑定后才开始提供服务，任一绑定失败都会终止启动；退出信号或任一 server 运行失败会触发两个 server 共同优雅关闭。

### 鉴权与访问范围

默认管理 listener 只绑定 loopback，未设置 token。Token 必须且只能来自以下三种来源之一：环境变量 `DNSHIJACKER_API_TOKEN`（推荐）、`-api-token-file`（推荐用于 secret 文件）或兼容参数 `-api-token`。`-api-token` 会把 secret 暴露在进程参数中，并在启动时记录警告；配置多个来源会导致启动失败。Token 文件最多读取 64 KiB，最终 token 最多 4096 字节，并移除常规的末尾换行。非 loopback 绑定仍必须得到非空 token，否则拒绝启动。

启用鉴权后，API 请求需携带 `Authorization: Bearer <token>`。下文未带鉴权的示例适用于默认本地配置，配置 token 后需为每次请求添加该请求头（Python 和 JavaScript 示例同样如此）：

```bash
DNSHIJACKER_API_TOKEN="your-token" ./dnshijacker
curl -H "Authorization: Bearer $DNSHIJACKER_API_TOKEN" http://127.0.0.1:8081/api/records
```

远程访问应通过 TLS 反向代理，并保留 Authorization 请求头。

### Docker 管理访问

默认管理地址绑定容器 loopback，单独映射端口无法访问；可用 `docker exec` 在运行中的容器内本地访问（以下假定容器名为 `dnshijacker`，Alpine 运行镜像自带 `wget`）：

```bash
docker exec dnshijacker wget -qO- http://127.0.0.1:8081/api/records
```

若需宿主机访问，应显式绑定 `0.0.0.0:8081` 并配置 token，仅发布到宿主机 loopback：

```bash
docker run --name dnshijacker-admin -d -e DNSHIJACKER_API_TOKEN -p 8080:8080 -p 127.0.0.1:8081:8081 -v "$PWD/dns_config.json:/app/dns_config.json:ro" dnshijacker -admin-address 0.0.0.0:8081
```

远程管理再通过 TLS 反向代理访问宿主机 `127.0.0.1:8081`。

## API 响应格式

所有 API 响应都是 JSON 格式，包含以下字段：

```jsonc
{
  "success": true/false,
  "message": "操作结果描述",
  "data": {}  // 可选，包含返回的数据
}
```

## 1. 查询记录 (GET)

### 查询所有记录

**请求**：
```bash
GET /api/records
```

**cURL 示例**：
```bash
curl -X GET "http://localhost:8081/api/records"
```

同一个「域名 + 类型」可能存在多条记录（`POST` 是追加语义）。列表接口会把它们**合并成一条**返回：

- `values` 按写入顺序拼接
- `ttl` 取这些记录中的**最大值**（仅用于列表展示；DNS 响应里每条记录仍使用各自的 TTL）
- 结果按 `name`、`type` 升序排序，保证输出稳定

**响应示例**：
```json
{
  "success": true,
  "message": "Retrieved 3 records",
  "data": [
    {
      "name": "api.example.com",
      "type": "A",
      "ttl": 600,
      "values": ["192.168.1.10", "192.168.1.11"]
    },
    {
      "name": "example.com",
      "type": "A",
      "ttl": 300,
      "values": ["192.168.1.1"]
    },
    {
      "name": "www.example.com",
      "type": "A",
      "ttl": 300,
      "values": ["192.168.1.2"]
    }
  ]
}
```

### 查询特定记录

**请求**：
```bash
GET /api/records?name=example.com&type=A
```

**参数**：

- `name` (必须) - 域名
- `type` (必须) - DNS 记录类型（A、AAAA、CNAME、TXT、MX、NS、PTR、SRV、CAA、HTTPS、SVCB）

**cURL 示例**：
```bash
curl -X GET "http://localhost:8081/api/records?name=example.com&type=A"
```

**响应示例** (成功)：
```json
{
  "success": true,
  "message": "Records retrieved successfully",
  "data": [
    {
      "name": "example.com",
      "type": "A",
      "ttl": 300,
      "values": ["192.168.1.1"]
    }
  ]
}
```

**响应示例** (未找到)：
```json
{
  "success": false,
  "message": "No record found for example.com A"
}
```

## 2. 添加记录 (POST)

**请求**：
```bash
POST /api/records
Content-Type: application/json

{
  "name": "newhost.example.com",
  "type": "A",
  "ttl": 300,
  "values": ["192.168.1.100"]
}
```

**请求体参数**：

- `name` (必须) - 域名
- `type` (必须) - DNS 记录类型
- `ttl` (可选) - 生存时间，默认 300 秒
- `values` (必须) - 值数组

**cURL 示例**：
```bash
curl -X POST "http://localhost:8081/api/records" -H "Content-Type: application/json" -d '{"name":"newhost.example.com","type":"A","ttl":300,"values":["192.168.1.100"]}'
```

**响应示例** (成功)：
```json
{
  "success": true,
  "message": "Record added successfully",
  "data": {
    "name": "newhost.example.com",
    "type": "A",
    "ttl": 300,
    "values": ["192.168.1.100"]
  }
}
```

状态码: `201 Created`

**响应示例** (错误)：
```json
{
  "success": false,
  "message": "'values' array must not be empty"
}
```

状态码: `400 Bad Request`

## 3. 覆盖记录 (PUT)

**请求**：
```bash
PUT /api/records
Content-Type: application/json

{
  "name": "example.com",
  "type": "A",
  "ttl": 600,
  "values": ["192.168.1.200", "192.168.1.201"]
}
```

**说明**：
PUT 校验成功后在一次写锁内原子替换旧记录；失败时保留旧记录。如果记录不存在，会创建新记录。

**cURL 示例**：
```bash
curl -X PUT "http://localhost:8081/api/records" -H "Content-Type: application/json" -d '{"name":"example.com","type":"A","ttl":600,"values":["192.168.1.200","192.168.1.201"]}'
```

**响应示例**：
```json
{
  "success": true,
  "message": "Record replaced successfully",
  "data": {
    "name": "example.com",
    "type": "A",
    "ttl": 600,
    "values": ["192.168.1.200", "192.168.1.201"]
  }
}
```

状态码: `200 OK`

## 4. 删除记录 (DELETE)

**请求**：
```bash
DELETE /api/records?name=example.com&type=A
```

**参数**：

- `name` (必须) - 域名
- `type` (必须) - DNS 记录类型

**cURL 示例**：
```bash
curl -X DELETE "http://localhost:8081/api/records?name=example.com&type=A"
```

**响应示例** (成功)：
```json
{
  "success": true,
  "message": "Record deleted successfully: example.com A"
}
```

状态码: `200 OK`

**响应示例** (未找到)：
```json
{
  "success": false,
  "message": "Record not found: example.com A"
}
```

状态码: `404 Not Found`

## 支持的记录类型

### A 记录 (IPv4)

```bash
curl -X POST "http://localhost:8081/api/records" -H "Content-Type: application/json" -d '{"name":"example.com","type":"A","ttl":300,"values":["192.168.1.1"]}'
```

### AAAA 记录 (IPv6)

```bash
curl -X POST "http://localhost:8081/api/records" -H "Content-Type: application/json" -d '{"name":"example.com","type":"AAAA","ttl":300,"values":["2001:db8::1"]}'
```

### CNAME 记录 (别名)

```bash
curl -X POST "http://localhost:8081/api/records" -H "Content-Type: application/json" -d '{"name":"alias.example.com","type":"CNAME","ttl":300,"values":["example.com"]}'
```

### TXT 记录

```bash
curl -X POST "http://localhost:8081/api/records" -H "Content-Type: application/json" -d '{"name":"example.com","type":"TXT","ttl":300,"values":["v=spf1 include:_spf.example.com ~all"]}'
```

### MX 记录 (邮件交换)

```bash
curl -X POST "http://localhost:8081/api/records" -H "Content-Type: application/json" -d '{"name":"example.com","type":"MX","ttl":300,"values":["10 mail.example.com","20 mail2.example.com"]}'
```

## 完整工作流程示例

### 1. 列出所有记录

```bash
curl "http://localhost:8081/api/records"
```

### 2. 添加新 A 记录

```bash
curl -X POST "http://localhost:8081/api/records" -H "Content-Type: application/json" -d '{"name":"dev.example.com","type":"A","ttl":300,"values":["192.168.1.50"]}'
```

### 3. 查询特定记录

```bash
curl "http://localhost:8081/api/records?name=dev.example.com&type=A"
```

### 4. 更新记录 (更改 IP)

```bash
curl -X PUT "http://localhost:8081/api/records" -H "Content-Type: application/json" -d '{"name":"dev.example.com","type":"A","ttl":300,"values":["192.168.1.51"]}'
```

### 5. 删除记录

```bash
curl -X DELETE "http://localhost:8081/api/records?name=dev.example.com&type=A"
```

## Python 示例

安装依赖（`requests` 用于 HTTP，`dnspython` 用于 [DNS 查询示例](HIJACK_GUIDE.md#使用-python-测试) 的二进制解析）：

```bash
python3 -m pip install requests dnspython
```

```python
#!/usr/bin/env python3
import requests

API_URL = "http://localhost:8081/api/records"

# 1. 列出所有记录
response = requests.get(API_URL, timeout=5)
response.raise_for_status()
print("All records:", response.json())

# 2. 添加新记录
new_record = {
    "name": "api.example.com",
    "type": "A",
    "ttl": 300,
    "values": ["192.168.1.100"]
}
response = requests.post(API_URL, json=new_record, timeout=5)
response.raise_for_status()
print("Added record:", response.json())

# 3. 查询特定记录
response = requests.get(API_URL, params={"name": "api.example.com", "type": "A"}, timeout=5)
response.raise_for_status()
print("Query result:", response.json())

# 4. 更新记录
update_record = {
    "name": "api.example.com",
    "type": "A",
    "ttl": 600,
    "values": ["192.168.1.101", "192.168.1.102"]
}
response = requests.put(API_URL, json=update_record, timeout=5)
response.raise_for_status()
print("Updated record:", response.json())

# 5. 删除记录
response = requests.delete(API_URL, params={"name": "api.example.com", "type": "A"}, timeout=5)
response.raise_for_status()
print("Deleted record:", response.json())
```

## Node.js/JavaScript 示例

```javascript
const API_URL = "http://localhost:8081/api/records";

// 1. 列出所有记录
fetch(API_URL)
  .then(r => r.json())
  .then(data => console.log("All records:", data));

// 2. 添加新记录
const newRecord = {
  name: "api.example.com",
  type: "A",
  ttl: 300,
  values: ["192.168.1.100"]
};

fetch(API_URL, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(newRecord)
})
  .then(r => r.json())
  .then(data => console.log("Added:", data));

// 3. 查询特定记录
fetch(API_URL + "?name=api.example.com&type=A")
  .then(r => r.json())
  .then(data => console.log("Query:", data));

// 4. 更新记录
const updateRecord = {
  name: "api.example.com",
  type: "A",
  ttl: 600,
  values: ["192.168.1.101", "192.168.1.102"]
};

fetch(API_URL, {
  method: "PUT",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(updateRecord)
})
  .then(r => r.json())
  .then(data => console.log("Updated:", data));

// 5. 删除记录
fetch(API_URL + "?name=api.example.com&type=A", {
  method: "DELETE"
})
  .then(r => r.json())
  .then(data => console.log("Deleted:", data));
```

## 错误处理

### 常见错误响应

#### 400 Bad Request
```json
{
  "success": false,
  "message": "'name' field is required"
}
```

#### 404 Not Found
```json
{
  "success": false,
  "message": "Record not found: example.com UNKNOWN"
}
```

#### 405 Method Not Allowed
```json
{
  "success": false,
  "message": "Method not allowed"
}
```

## CORS 支持

API 默认允许所有来源的跨域请求，可用 `-cors-origin https://admin.example.com` 限制来源。CORS 不代替 Bearer 鉴权。默认响应头包含：

```
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS
Access-Control-Allow-Headers: Content-Type, Authorization
```

## 日志输出

所有应用日志使用标准库 `log/slog`，text 和 JSON 格式均按级别输出结构化事件。`-log-level debug|info|warn|error` 默认 `info`；`-log-format text|json` 默认 `text`。启动失败输出 error 级别日志后以非零状态退出。

API 操作日志除标准日志元数据外，只包含 `operation`、`type` 和 `value_count` 操作字段，不包含记录 `name` 或 `values`。这些字段约束不保证任意错误文本都被脱敏。日志仍受 `-log-level` 过滤。

```bash
./dnshijacker -log-level info -log-format json
```

DNS 查询日志由 `-query-log` 控制，默认 `false`。`-query-log-every` 默认 `1`，必须为正整数；开启查询日志后，每 N 个有效单 Question 查询采样 1 个。事件为 info 级别，仍受 `-log-level` 过滤，包含 `qtype`、`source`（`local` 或 `upstream`）、`rcode`、`duration_ms`。`-log-query-names` 默认 `false`，仅开启该项时查询事件才包含 `qname`；默认不记录查询域名。

## DoH 请求保护与 RFC 8484 校验

- `-max-concurrent` 默认 `256`，全局限制 `/dns-query` GET/POST 并发；设为 `0` 禁用。并发已满时立即返回 `429 Too Many Requests` 和 `Retry-After: 1`。
- `-rate-limit` 默认每个客户端 IP 每秒 `100`，`-rate-burst` 默认 `200`；两者都设为 `0` 时禁用。客户端 IP 仅取 TCP `RemoteAddr`，不信任 `X-Forwarded-For`。
- 两种限制只作用于 `/dns-query` GET/POST，不作用于 OPTIONS、健康检查和本管理 API。
- POST 的 `Content-Type` 必须为 `application/dns-message`，允许媒体类型参数。GET 必须恰好包含一个 `dns` 参数，其值必须是 raw、无 padding 的 base64url。
- 不支持的方法返回 `405 Method Not Allowed` 和 `Allow` 响应头；响应包含 `X-Content-Type-Options: nosniff`。
- 上游 HTTP 200 响应必须使用 `Content-Type: application/dns-message`，且 DNS 消息必须设置 QR，并与请求的 ID、Question 数量及每个 Question 的 name/type/class 一致。异常上游响应对客户端统一返回通用 `500`，不暴露内部细节。

## 限制

- API 仅在管理 listener 启用时可用，与 `-hijack` 开关无关；`-admin-address ""` 会关闭管理 listener
- **变更只保存在内存中**：重启进程后全部丢失；启用劫持时重新加载 `dns_config.json`，API 不会回写配置文件
- 名称和类型参数会自动规范化（小写/大写）
- 同一个「域名 + 类型」可以有多个值，`POST` 是追加、`PUT` 是覆盖
- TTL 的默认值为 300 秒
- 值数组不能为空
- 配置文件和 API 使用相同的记录校验；非法类型、域名、IP、MX 或超长 TXT 会被拒绝，API 返回 400，失败的写入保留原有记录
- TTL 范围为 0–2147483647；API 将 0 或省略值设为 300，配置文件保留 TTL 0
- 每条记录最多 256 个值，单值最多 65535 字节（TXT 还需满足 RDATA 长度限制），整个记录库最多 10000 个值
- 同一域名和类型内不允许重复值（包括跨 POST 追加的重复值）；CNAME 必须仅有一个目标，且不能与同名其他类型共存
- PUT 在一次写锁内完成替换，查询不会看到中间的空记录状态

新增类型的 `values` 使用以下格式：

- NS、PTR：域名，例如 `ns1.example.com`
- SRV：`<priority> <weight> <port> <target>`，例如 `10 5 443 service.example.com`
- CAA：标准 zone-file RDATA，例如 `0 issue "letsencrypt.org"`
- HTTPS、SVCB：标准 zone-file RDATA，例如 `1 svc.example.com. alpn="h2,h3" port="443"`；参数键必须严格递增且不能重复，priority 0 的 alias mode 不能包含参数

## 导出当前配置

```bash
curl --fail --show-error http://127.0.0.1:8081/api/config --output dns_config.export.json
```

响应是可供 `-config` 重新加载的 `ConfigFile` JSON，包含当前 `dnsApi` 和所有独立记录项。导出不会合并不同 TTL 的同一 RRset；记录按名称、类型、TTL和值确定性排序。响应带有 `Cache-Control: no-store` 和下载文件名。该端点只支持 GET、OPTIONS；启用 Token 后需要相同的 `Authorization: Bearer ...` 请求头。

## 与 DNS 查询的关系

当 DNS 客户端查询时：

1. 如果存在匹配的劫持记录（来自配置文件或 API），返回配置的值
2. 没有直接记录时尝试本地 CNAME，沿本地目标继续查找；外部目标只返回别名链，由客户端解析器继续解析
3. 没有本地记录或别名时转发到 `dnsApi` 上游（默认 Google DNS）

CNAME 链最多包含 16 个别名；循环或超长链返回 SERVFAIL。显式 CNAME 查询只返回所查询的别名。空 Question 或多 Question 查询返回 FORMERR。

这样可以选择性地劫持某些域名，其他域名正常转发。关闭劫持（`-hijack=false`）时本地记录和 CNAME 均不参与解析，所有查询都会转发。

DoH 成功答案的 `Cache-Control: max-age` 使用 Answer、Authority、Additional 中所有普通 RR 的最小 TTL，忽略 OPT。零 TTL、截断、错误、NXDOMAIN 和 NODATA 均返回 `no-store`。上游 HTTP `Age` 会折减记录 TTL，再计算 HTTP 缓存有效期。目前没有内存查询缓存；此规则与 API 记录列表展示的最大 TTL 无关。

## 安全建议

1. 管理 API 默认只监听 loopback；优先通过 `DNSHIJACKER_API_TOKEN` 或 `-api-token-file` 配置 Bearer 鉴权，避免用会泄漏到进程参数的 `-api-token`；非 loopback 绑定必须配置最终 token；无需 API 时用 `-admin-address ""` 关闭
2. 远程访问使用 TLS 反向代理加密传输，并限制来源；通过 `-cors-origin` 限制浏览器跨域来源
3. 变更不持久化，重要记录请写进 `dns_config.json` 而不是只通过 API 添加
4. 按需保留 API 操作日志并控制日志访问权限；操作事件不包含记录名称和值，不能据此还原完整变更内容
5. 反向代理部署时，内置限流看到的是直连代理 IP，且不会信任 `X-Forwarded-For`；如需按真实客户端限流，应在可信代理上实施

## 故障排除

### API 端点不可用

- API 与 `-hijack` 无关；确认未通过 `-admin-address ""` 关闭管理 listener，并检查管理地址和路径（默认 `127.0.0.1:8081/api/records`）；`-port` 只修改 DNS 端口
- 检查启动日志和监听状态：任一启用的 listener 绑定失败会导致整体启动失败；非 loopback 管理地址未配置 token 也会拒绝启动
- 配置 token 后请求需携带正确的 Authorization 请求头；容器默认 loopback 绑定需通过 `docker exec` 访问，或按上文显式修改绑定并配置 token、宿主机 loopback 端口映射

### 记录未被应用

- 确保通过 API 添加的记录名称和类型正确（域名、类型需与查询完全一致）
- 关闭劫持（`-hijack=false`）时 API 记录不会参与解析
- 使用 GET 请求验证记录是否存在
- 重启后 API 添加的记录会丢失，需要重新添加或写进配置文件

### CORS 错误

- 确保浏览器请求的 Origin 被允许（默认允许所有）
- 检查请求的 Content-Type 是否为 application/json
