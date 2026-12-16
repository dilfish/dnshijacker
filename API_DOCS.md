# DNS Hijacker API 文档

本文档描述了 DNSHijacker 的 HTTP API 端点，用于管理 DNS 记录（CRUD 操作）。

## 概述

API 端点为 `/api/records`，**始终注册**，与 `-hijack` 开关无关：即使关闭劫持也可以用它查看和预置记录（关闭劫持时这些记录不影响查询结果）。支持以下操作：
- **GET** - 查询 DNS 记录
- **POST** - 添加 DNS 记录
- **PUT** - 覆盖 DNS 记录
- **DELETE** - 删除 DNS 记录

## 启动服务器

```bash
./dnshijacker                 # -hijack 默认为 true
./dnshijacker -port :9999     # 指定端口
```

服务器会在 `http://localhost:8080` 启动，API 端点为 `http://localhost:8080/api/records`。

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
curl -X GET "http://localhost:8080/api/records"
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
- `type` (必须) - DNS 记录类型 (A, AAAA, CNAME, TXT, MX)

**cURL 示例**：
```bash
curl -X GET "http://localhost:8080/api/records?name=example.com&type=A"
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
curl -X POST "http://localhost:8080/api/records" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "newhost.example.com",
    "type": "A",
    "ttl": 300,
    "values": ["192.168.1.100"]
  }'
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
PUT 会先删除旧记录，再添加新记录。如果记录不存在，会创建新记录。

**cURL 示例**：
```bash
curl -X PUT "http://localhost:8080/api/records" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "example.com",
    "type": "A",
    "ttl": 600,
    "values": ["192.168.1.200", "192.168.1.201"]
  }'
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
curl -X DELETE "http://localhost:8080/api/records?name=example.com&type=A"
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
curl -X POST "http://localhost:8080/api/records" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "example.com",
    "type": "A",
    "ttl": 300,
    "values": ["192.168.1.1"]
  }'
```

### AAAA 记录 (IPv6)

```bash
curl -X POST "http://localhost:8080/api/records" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "example.com",
    "type": "AAAA",
    "ttl": 300,
    "values": ["2001:db8::1"]
  }'
```

### CNAME 记录 (别名)

```bash
curl -X POST "http://localhost:8080/api/records" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "alias.example.com",
    "type": "CNAME",
    "ttl": 300,
    "values": ["example.com"]
  }'
```

### TXT 记录

```bash
curl -X POST "http://localhost:8080/api/records" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "example.com",
    "type": "TXT",
    "ttl": 300,
    "values": ["v=spf1 include:_spf.example.com ~all"]
  }'
```

### MX 记录 (邮件交换)

```bash
curl -X POST "http://localhost:8080/api/records" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "example.com",
    "type": "MX",
    "ttl": 300,
    "values": ["10 mail.example.com", "20 mail2.example.com"]
  }'
```

## 完整工作流程示例

### 1. 列出所有记录

```bash
curl "http://localhost:8080/api/records"
```

### 2. 添加新 A 记录

```bash
curl -X POST "http://localhost:8080/api/records" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "dev.example.com",
    "type": "A",
    "ttl": 300,
    "values": ["192.168.1.50"]
  }'
```

### 3. 查询特定记录

```bash
curl "http://localhost:8080/api/records?name=dev.example.com&type=A"
```

### 4. 更新记录 (更改 IP)

```bash
curl -X PUT "http://localhost:8080/api/records" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "dev.example.com",
    "type": "A",
    "ttl": 300,
    "values": ["192.168.1.51"]
  }'
```

### 5. 删除记录

```bash
curl -X DELETE "http://localhost:8080/api/records?name=dev.example.com&type=A"
```

## Python 示例

```python
#!/usr/bin/env python3
import requests
import json

API_URL = "http://localhost:8080/api/records"

# 1. 列出所有记录
response = requests.get(API_URL)
print("All records:", response.json())

# 2. 添加新记录
new_record = {
    "name": "api.example.com",
    "type": "A",
    "ttl": 300,
    "values": ["192.168.1.100"]
}
response = requests.post(API_URL, json=new_record)
print("Added record:", response.json())

# 3. 查询特定记录
response = requests.get(API_URL, params={"name": "api.example.com", "type": "A"})
print("Query result:", response.json())

# 4. 更新记录
update_record = {
    "name": "api.example.com",
    "type": "A",
    "ttl": 600,
    "values": ["192.168.1.101", "192.168.1.102"]
}
response = requests.put(API_URL, json=update_record)
print("Updated record:", response.json())

# 5. 删除记录
response = requests.delete(API_URL, params={"name": "api.example.com", "type": "A"})
print("Deleted record:", response.json())
```

## Node.js/JavaScript 示例

```javascript
const API_URL = "http://localhost:8080/api/records";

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

API 已启用 CORS，支持所有来源的跨域请求。响应头包含：

```
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS
Access-Control-Allow-Headers: Content-Type
```

## 日志输出

服务器会记录所有 API 操作：

```
[DNSHijacker] 2025/12/29 15:35:30 API: Added DNS record: api.example.com A -> [192.168.1.100]
[DNSHijacker] 2025/12/29 15:35:35 API: Replaced DNS record: api.example.com A -> [192.168.1.101 192.168.1.102]
[DNSHijacker] 2025/12/29 15:35:40 API: Deleted DNS record: api.example.com A
```

## 限制

- API 始终可用，与 `-hijack` 开关无关
- **变更只保存在内存中**：重启进程后全部丢失，并重新加载 `dns_config.json`；API 不会回写配置文件
- 名称和类型参数会自动规范化（小写/大写）
- 同一个「域名 + 类型」可以有多个值，`POST` 是追加、`PUT` 是覆盖
- TTL 的默认值为 300 秒
- 值数组不能为空
- 配置文件和 API 使用相同的记录校验；非法类型、域名、IP、MX 或超长 TXT 会被拒绝，API 返回 400，失败的写入保留原有记录
- TTL 范围为 0–2147483647；API 将 0 或省略值设为 300，配置文件保留 TTL 0
- 每条记录最多 256 个值，单值最多 65535 字节（TXT 还需满足 RDATA 长度限制），整个记录库最多 10000 个值
- 同一域名和类型内不允许重复值（包括跨 POST 追加的重复值）；CNAME 必须仅有一个目标，且不能与同名其他类型共存
- PUT 在一次写锁内完成替换，查询不会看到中间的空记录状态

## 与 DNS 查询的关系

当 DNS 客户端查询时：

1. 如果存在匹配的劫持记录（来自配置文件或 API），返回配置的值
2. 没有直接记录时尝试本地 CNAME，沿本地目标继续查找；外部目标只返回别名链，由客户端解析器继续解析
3. 没有本地记录或别名时转发到 `dnsApi` 上游（默认 Google DNS）

CNAME 链最多包含 16 个别名；循环或超长链返回 SERVFAIL。显式 CNAME 查询只返回所查询的别名。空 Question 或多 Question 查询返回 FORMERR。

这样可以选择性地劫持某些域名，其他域名正常转发。关闭劫持（`-hijack=false`）时上述第 1 步不生效，所有查询都会转发。

## 安全建议

1. API 没有鉴权，且 CORS 允许所有来源；对外暴露前请放在带鉴权的反向代理之后，或用防火墙限制来源
2. 使用 HTTPS 加密传输
3. 变更不持久化，重要记录请写进 `dns_config.json` 而不是只通过 API 添加
4. 记录所有 API 操作用于审计

## 故障排除

### API 端点不可用

- API 与 `-hijack` 无关，端点始终注册；先确认进程在监听、端口和路径正确（`/api/records`）
- 检查服务器日志中的 `main.go: API endpoints available at ...` 消息

### 记录未被应用

- 确保通过 API 添加的记录名称和类型正确（域名、类型需与查询完全一致）
- 关闭劫持（`-hijack=false`）时 API 记录不会参与解析
- 使用 GET 请求验证记录是否存在
- 重启后 API 添加的记录会丢失，需要重新添加或写进配置文件

### CORS 错误

- 确保浏览器请求的 Origin 被允许（默认允许所有）
- 检查请求的 Content-Type 是否为 application/json
