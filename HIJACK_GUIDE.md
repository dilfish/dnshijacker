# DNS 劫持功能指南

本指南说明如何使用 DNSHijacker 的 DNS 记录劫持功能。

## 概述

DNS 劫持功能允许你配置特定的 DNS 记录，当客户端查询这些记录时，服务器会返回配置的值，而不是向 Google DNS API 转发查询。

## 工作原理

1. **启用劫持**：使用 `-hijack` 标志启动服务器
2. **加载配置**：从 JSON 配置文件读取 DNS 记录
3. **查询匹配**：收到 DNS 查询时，先检查配置的记录
4. **返回或转发**：
   - 如果配置中有匹配的记录，直接返回配置的值
   - 如果没有匹配的记录，转发到 Google DNS API

## 配置文件格式

配置文件是 JSON 格式，包含 DNS 记录数组。每条记录有以下字段：

```json
[
  {
    "name": "example.com",      // 域名（支持子域名）
    "type": "A",                // DNS 记录类型（A, AAAA, CNAME, TXT, MX）
    "ttl": 300,                 // TTL（生存时间）
    "values": ["192.168.1.1"]   // 记录值数组（IP地址、主机名等）
  }
]
```

### 支持的记录类型

- **A**：IPv4 地址
- **AAAA**：IPv6 地址
- **CNAME**：别名
- **TXT**：文本记录
- **MX**：邮件交换记录

## 示例配置

### dns_config.json

```json
[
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
```

## 使用方法

### 1. 启用劫持功能

使用 `-hijack` 标志启动服务器：

```bash
./dnshijacker -hijack
```

这会使用默认配置文件 `dns_config.json`。

### 2. 使用自定义配置文件

```bash
./dnshijacker -hijack -config /path/to/custom_config.json
```

### 3. 指定端口

```bash
./dnshijacker -hijack -port :9999
```

### 4. 不启用劫持（默认行为）

```bash
./dnshijacker
```

不使用 `-hijack` 标志时，所有 DNS 查询都会转发到 Google DNS API。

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

启用劫持时，服务器会输出详细的日志：

```
[DNSHijacker] 2025/12/29 15:25:30 Loaded DNS record: example.com. A -> [192.168.1.1] (TTL: 300)
[DNSHijacker] 2025/12/29 15:25:30 Loaded 7 DNS records from config
[DNSHijacker] 2025/12/29 15:25:30 DNS hijacking enabled with config: dns_config.json
[DNSHijacker] 2025/12/29 15:25:30 Starting DNS over HTTP server on :8080
[DNSHijacker] 2025/12/29 15:25:30 DNS hijacking is ENABLED
```

查询时的日志：

```
[DNSHijacker] 2025/12/29 15:25:35 DNS Query: example.com. A
[DNSHijacker] 2025/12/29 15:25:35 Found hijacked record for example.com. A
```

或者（未找到时转发）：

```
[DNSHijacker] 2025/12/29 15:25:35 DNS Query: google.com. A
[DNSHijacker] 2025/12/29 15:25:35 Forwarding to Google DNS: google.com. A
```

## 高级用法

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

### 4. 域名和子域名

```json
[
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
    "name": "*.example.com",
    "type": "A",
    "ttl": 300,
    "values": ["192.168.1.3"]
  }
]
```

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

如果查询返回 NXDOMAIN（域名不存在）：

- 检查配置中的域名是否正确
- 确保记录类型匹配（A、AAAA、CNAME 等）
- 检查大小写是否匹配

### 4. 没有劫持但应该有

- 确保使用了 `-hijack` 标志启动服务器
- 检查日志中的 "DNS hijacking is ENABLED"
- 验证配置文件是否正确加载

## 性能考虑

- 劫持检查使用哈希表，O(1) 时间复杂度
- 线程安全：使用 RWMutex 进行并发控制
- 零转发开销：找到匹配的记录时不需要网络请求

## 安全考虑

1. **配置文件权限**：确保配置文件只能被授权用户读取
2. **输入验证**：IP 地址和域名都经过验证
3. **日志信息**：包含所有查询和转发的详细日志
4. **CORS 头**：仍然允许所有来源（可根据需要限制）

## 生产部署

### Docker 部署

```bash
# 构建镜像
docker build -t dnshijacker .

# 运行容器（启用劫持）
docker run -d \
  -p 8080:8080 \
  -v /path/to/dns_config.json:/app/dns_config.json \
  dnshijacker -hijack -config /app/dns_config.json
```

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

### 1. 本地开发环境

重定向开发域名到本地服务器：

```json
[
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
```

### 2. 服务迁移

在迁移期间指向新服务器：

```json
[
  {
    "name": "example.com",
    "type": "A",
    "ttl": 300,
    "values": ["192.168.100.1"]  // 新服务器 IP
  }
]
```

### 3. 地理位置负载均衡

根据客户端位置返回不同的 IP（需要应用级支持）：

```json
[
  {
    "name": "cdn.example.com",
    "type": "A",
    "ttl": 60,
    "values": ["203.0.113.1", "198.51.100.1", "192.0.2.1"]
  }
]
```

### 4. 多租户 DNS

为不同的客户提供不同的解析结果：

```json
[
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
```

## 许可证

MIT
