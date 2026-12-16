# DNS 劫持功能指南

本指南说明如何使用 DNSHijacker 的 DNS 记录劫持功能。

## 概述

DNS 劫持功能允许你配置特定的 DNS 记录，当客户端查询这些记录时，服务器会返回配置的值，而不是把查询转发给上游 DoH 服务（`dnsApi`，默认 Google DNS）。

## 工作原理

1. **启用劫持**：`-hijack` 默认为 `true`，无需显式传入；设为 `false` 可关闭
2. **加载配置**：启动时从 `-config` 指定的 JSON 文件读取记录，也可通过 `/api/records` 动态增删改
3. **查询匹配**：收到 DNS 查询时，按「域名 + 类型」精确查找记录
4. **返回或转发**：
   - 命中配置的记录：直接返回配置的值
   - 未命中：转发到 `dnsApi` 上游

## 配置文件格式

配置文件是 JSON 对象：`dnsApi` 是可选的上游 DoH 地址，`records` 是 DNS 记录数组。每条记录有以下字段：

```json
{
  "dnsApi": "https://dns.google/dns-query",
  "records": [
    {
      "name": "example.com",
      "type": "A",
      "ttl": 300,
      "values": ["192.168.1.1"]
    }
  ]
}
```

字段说明（标准 JSON，不支持注释）：

- `name`：要劫持的域名。子域名需逐条列出，不支持通配符。
- `type`：记录类型，支持 `A`、`AAAA`、`CNAME`、`TXT`、`MX`。
- `ttl`：生存时间（秒）。
- `values`：记录值数组，A 为 IPv4、AAAA 为 IPv6、CNAME 为主机名、TXT 为文本、MX 为 `"<优先级> <主机名>"`。

补充说明：

- `CNAME` 的值和 `MX` 的主机名会自动补全为 FQDN（结尾加点），配置里不必显式写尾点。
- `MX` 的值格式是 `"<优先级> <主机名>"`，例如 `"10 mail.example.com"`。
- `TXT` 值超过 255 字节时会自动拆成多个 `<character-string>`，适用于 DKIM 公钥、长 SPF 等场景。
- 域名和记录类型大小写不敏感；配置中的非法域名、类型或值会在加载时被拒绝。启用劫持时配置加载失败会终止启动，避免意外转发查询。

### 支持的记录类型

- **A**：IPv4 地址
- **AAAA**：IPv6 地址
- **CNAME**：别名
- **TXT**：文本记录
- **MX**：邮件交换记录

## 示例配置

### dns_config.json

```json
{
  "dnsApi": "https://dns.google/dns-query",
  "records": [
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
    },
    {
      "name": "api.example.com",
      "type": "A",
      "ttl": 600,
      "values": ["192.168.1.10", "192.168.1.11"]
    },
    {
      "name": "example.com",
      "type": "AAAA",
      "ttl": 300,
      "values": ["2001:db8::1"]
    },
    {
      "name": "redirect.example.com",
      "type": "CNAME",
      "ttl": 300,
      "values": ["example.com"]
    },
    {
      "name": "example.com",
      "type": "TXT",
      "ttl": 300,
      "values": ["v=spf1 include:_spf.example.com ~all"]
    },
    {
      "name": "example.com",
      "type": "MX",
      "ttl": 300,
      "values": ["10 mail.example.com"]
    }
  ]
}
```

## 使用方法

### 1. 使用默认配置启动

`-hijack` 默认为 `true`，直接启动就会加载 `dns_config.json`：

```bash
./dnshijacker
```

### 2. 使用自定义配置文件

```bash
./dnshijacker -config /path/to/custom_config.json
```

### 3. 指定端口

`-port` 只更改 DNS 和健康检查端口，不改变管理端口。管理 API 默认独立监听 `127.0.0.1:8081`，DNS listener 不注册 `/api/records`；使用 `-admin-address` 更改管理地址，传入空字符串可关闭管理 listener：

```bash
./dnshijacker -port :9999
./dnshijacker -admin-address ""
```

### 4. 不启用劫持

```bash
./dnshijacker -hijack=false
```

此时不读取配置文件，所有 DNS 查询都转发到 `dnsApi` 上游（默认 Google DNS）。`/api/records` 与 `-hijack` 无关，管理 listener 启用时仍可使用，但通过它添加的记录不会影响查询结果。

所有启用的 listener 都成功绑定后才开始提供服务；任一绑定失败都会终止启动。收到退出信号或任一 server 运行失败时，两个 server 共同优雅关闭。

## 测试劫持功能

### 使用 curl 测试

创建一个 DNS 查询来测试。首先需要生成 DNS 查询二进制数据。

#### 方法 1：使用 dig 生成查询

```bash
# 生成 example.com 的 A 记录查询
dig example.com +noall +question @127.0.0.1 -p 8080 | head -2
```

#### 方法 2：使用预编码的查询

```bash
# 查询 example.com A 记录（已编码的 DNS 查询）
curl "http://localhost:8080/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"
```

### 使用 Python 测试

```python
#!/usr/bin/env python3
import requests
import dns.message
import dns.name
import dns.rdatatype

# 创建 DNS 查询
qname = dns.name.from_text('example.com.')
query = dns.message.make_query(qname, dns.rdatatype.A)

# 发送到本地 DoH 服务器（启用劫持）
response = requests.post(
    'http://localhost:8080/dns-query',
    data=query.to_wire(),
    headers={'Content-Type': 'application/dns-message'}
)

# 解析响应
answer = dns.message.from_wire(response.content)
print("Response from hijacked DNS:")
for rrset in answer.answer:
    print(f"  {rrset}")

# 比较：查询未配置的域名（会转发到 Google DNS）
qname2 = dns.name.from_text('google.com.')
query2 = dns.message.make_query(qname2, dns.rdatatype.A)

response2 = requests.post(
    'http://localhost:8080/dns-query',
    data=query2.to_wire(),
    headers={'Content-Type': 'application/dns-message'}
)

answer2 = dns.message.from_wire(response2.content)
print("\nResponse from Google DNS (forwarded):")
for rrset in answer2.answer:
    print(f"  {rrset}")
```

### 使用 dnstester.sh 脚本

项目包含一个示例脚本 `example_client.sh`，可以用来测试服务：

```bash
chmod +x example_client.sh
./example_client.sh
```

## 日志输出

启用劫持时，服务器会输出详细日志。日志开启了 `log.Lshortfile`，每行带文件名和行号（具体行号随版本变化）：

```
[DNSHijacker] 2025/12/29 15:25:30 hijack.go:69: DNS API endpoint: https://dns.google/dns-query
[DNSHijacker] 2025/12/29 15:25:30 hijack.go:92: Loaded DNS record: example.com. A -> [192.168.1.1] (TTL: 300)
[DNSHijacker] 2025/12/29 15:25:30 hijack.go:96: Loaded 7 DNS records from config
[DNSHijacker] 2025/12/29 15:25:30 main.go:43: DNS hijacking enabled with config: dns_config.json
[DNSHijacker] 2025/12/29 15:25:30 main.go:63: Starting DNS over HTTP server on :8080
```

关闭劫持时会看到 `main.go:46: DNS hijacking is DISABLED (use -hijack flag to enable)`。

查询时的日志：

```
[DNSHijacker] 2025/12/29 15:25:35 hijack.go:287: DNS Query: example.com. A
[DNSHijacker] 2025/12/29 15:25:35 hijack.go:293: Found hijacked record for example.com. A
```

或者（未找到时转发）：

```
[DNSHijacker] 2025/12/29 15:25:35 hijack.go:287: DNS Query: google.com. A
[DNSHijacker] 2025/12/29 15:25:35 hijack.go:297: Forwarding to Google DNS: google.com. A
```

## 高级用法

以下片段都是 `records` 数组中的单条记录，放进完整配置的 `records` 里即可。

### 1. 多个值的 A 记录（负载均衡）

```json
{
  "name": "api.example.com",
  "type": "A",
  "ttl": 60,
  "values": ["192.168.1.10", "192.168.1.11", "192.168.1.12"]
}
```

服务器会返回所有值。

### 2. IPv6 记录

```json
{
  "name": "example.com",
  "type": "AAAA",
  "ttl": 300,
  "values": ["2001:db8::1", "2001:db8::2"]
}
```

### 3. CNAME 记录（别名）

```json
{
  "name": "alias.example.com",
  "type": "CNAME",
  "ttl": 300,
  "values": ["example.com"]
}
```

值不必带结尾的点，服务器会自动补全为 FQDN。

### 4. 域名和子域名（不支持通配符）

```json
{
  "dnsApi": "https://dns.google/dns-query",
  "records": [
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

匹配是按「域名 + 类型」精确进行的，**不支持 `*.example.com` 这类通配符**：每个子域名都要单独列一条，未列出的子域名会转发到上游。

## 故障排除

### 1. 配置文件找不到

```
[DNSHijacker] Warning: Failed to load config file: open dns_config.json: no such file or directory
```

**解决方案**：确保配置文件存在，或使用 `-config` 标志指定正确的路径。

### 2. 配置文件格式错误

```
[DNSHijacker] Warning: Failed to parse config file: invalid character
```

**解决方案**：检查 JSON 格式是否正确。使用在线 JSON 验证器。

### 3. DNS 查询返回 NXDOMAIN

命中劫持的记录不会返回 NXDOMAIN——只有转发到上游后，上游判定域名不存在时才会出现。排查顺序：

- 看日志里有没有 `Found hijacked record for ...`：没有就说明未命中，查询被转发了
- 核对名称是否**完全一致**（子域名要单独配置，不支持通配符）
- 核对记录类型与 CNAME 目标：A/AAAA 查询可以沿本地 CNAME 解析；外部目标仅返回别名链，需要客户端解析器继续解析
- 大小写不敏感，但多余的结尾点/空格会被规范化，无需手动处理

### 4. 没有劫持但应该有

- `-hijack` 默认就是 `true`，确认没有被显式传成 `-hijack=false`
- 检查启动日志里的 `Loaded N DNS records from config`；`N` 为 0 说明配置没被加载
- 确认配置文件路径正确（`-config`，默认 `dns_config.json`，相对于工作目录）

## 性能考虑

- 劫持检查使用哈希表，O(1) 时间复杂度
- 线程安全：使用 RWMutex 进行并发控制
- 零转发开销：找到匹配的记录时不需要网络请求
- 成功答案的 `Cache-Control: max-age` 取 Answer、Authority、Additional 中所有普通 RR 的最小 TTL，忽略 OPT；零 TTL、截断、错误、NXDOMAIN 和 NODATA 均为 `no-store`
- 上游 HTTP `Age` 会折减响应记录的 TTL，再据此计算 HTTP 缓存有效期；目前没有内存查询缓存

## 安全考虑

1. **配置文件权限**：确保配置文件只能被授权用户读取
2. **输入验证**：IP 地址和域名在构造响应前会经过校验，非法值被跳过并记日志
3. **日志信息**：包含所有查询和转发的详细日志
4. **CORS 头**：默认允许所有来源，可用 `-cors-origin` 限制；CORS 不能代替鉴权
5. **API 鉴权**：管理 API 默认仅监听 `127.0.0.1:8081`，可用 `-api-token` 启用 Bearer 鉴权，请求需携带 `Authorization: Bearer <token>`。非 loopback 绑定必须配置 token，否则拒绝启动；远程访问应经过 TLS 反向代理。无需管理 API 时使用 `-admin-address ""` 关闭
6. **变更持久化**：API 变更只存在内存里，重启丢失，重要记录应写入配置文件

## 生产部署

本服务适用于受控环境；部署时需配置访问控制与 TLS 终止。

### Docker 部署

```bash
# 构建镜像
docker build -t dnshijacker .

# 运行容器（挂载配置文件；-hijack 默认为 true）
docker run --name dnshijacker -d -p 8080:8080 -v /path/to/dns_config.json:/app/dns_config.json:ro dnshijacker
```

容器内工作目录是 `/app`，默认读取 `/app/dns_config.json`；也可以用 `-config /path/to/file` 指定其他路径。

默认管理 listener 绑定容器 loopback，单独发布 8081 端口无法访问它。可以通过 `docker exec` 在容器内访问（Alpine 运行镜像自带 `wget`）：

```bash
docker exec dnshijacker wget -qO- http://127.0.0.1:8081/api/records
```

若需从宿主机访问，显式绑定 `0.0.0.0:8081` 并配置 token，同时仅映射到宿主机 loopback：

```bash
docker run --name dnshijacker-admin -d -p 8080:8080 -p 127.0.0.1:8081:8081 -v /path/to/dns_config.json:/app/dns_config.json:ro dnshijacker -admin-address 0.0.0.0:8081 -api-token "$DNSHIJACKER_API_TOKEN"
curl -H "Authorization: Bearer $DNSHIJACKER_API_TOKEN" http://127.0.0.1:8081/api/records
```

远程管理应通过 TLS 反向代理转发至宿主机 `127.0.0.1:8081`，并保留 Authorization 请求头。下方 Nginx 示例只代理 DoH。

### Systemd 服务

创建 `/etc/systemd/system/dnshijacker.service`：

```ini
[Unit]
Description=DNS over HTTP with Hijacking
After=network.target

[Service]
Type=simple
User=dns
WorkingDirectory=/opt/dnshijacker
ExecStart=/opt/dnshijacker/dnshijacker -hijack -config /etc/dnshijacker/dns_config.json
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

启动服务：

```bash
sudo systemctl enable dnshijacker
sudo systemctl start dnshijacker
```

### Nginx 反向代理

```nginx
server {
    listen 443 ssl http2;
    server_name doh.example.com;

    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;

    location /dns-query {
        proxy_pass http://localhost:8080;
        proxy_set_header Content-Type "application/dns-message";
        proxy_buffering off;
    }
}
```

## 常见用例

以下都是可以直接保存为配置文件的完整内容。

### 1. 本地开发环境

重定向开发域名到本地服务器：

```json
{
  "records": [
    {
      "name": "dev.example.com",
      "type": "A",
      "ttl": 60,
      "values": ["127.0.0.1"]
    },
    {
      "name": "api.dev.example.com",
      "type": "A",
      "ttl": 60,
      "values": ["127.0.0.1"]
    }
  ]
}
```

### 2. 服务迁移

在迁移期间指向新服务器（`192.168.100.1` 即新服务器 IP）：

```json
{
  "records": [
    {
      "name": "example.com",
      "type": "A",
      "ttl": 300,
      "values": ["192.168.100.1"]
    }
  ]
}
```

### 3. 地理位置负载均衡

根据客户端位置返回不同的 IP（需要应用级支持）：

```json
{
  "records": [
    {
      "name": "cdn.example.com",
      "type": "A",
      "ttl": 60,
      "values": ["203.0.113.1", "198.51.100.1", "192.0.2.1"]
    }
  ]
}
```

### 4. 多租户 DNS

为不同的客户提供不同的解析结果：

```json
{
  "records": [
    {
      "name": "customer1.example.com",
      "type": "A",
      "ttl": 300,
      "values": ["192.168.1.1"]
    },
    {
      "name": "customer2.example.com",
      "type": "A",
      "ttl": 300,
      "values": ["192.168.1.2"]
    }
  ]
}
```

## 许可证

MIT
