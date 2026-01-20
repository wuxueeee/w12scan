# W12Scan 网络空间搜索引擎

基于 W12Scan 改造的企业级网络空间搜索引擎，类似于 FOFA、零零信安（0.zone）等商业产品。

## 🌟 功能特性

### 核心功能
- **分布式扫描引擎**: 基于 Celery 的高性能分布式扫描系统
- **FOFA 风格查询**: 支持 FOFA 语法的网络空间资产搜索
- **指纹识别系统**: 内置 50+ 常见应用指纹，支持自定义扩展
- **RESTful API**: 完整的 API 接口，支持 JWT 和 API Key 认证
- **统计分析**: 端口、服务、地理位置等多维度统计

### 技术特性
- **高可扩展性**: 微服务架构，支持水平扩展
- **容器化部署**: 完整的 Docker 和 Kubernetes 支持
- **高性能搜索**: 基于 Elasticsearch 的毫秒级查询
- **任务调度**: Celery + Redis 分布式任务队列

## 🏗️ 架构设计

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              负载均衡层 (Nginx/HAProxy)                        │
├─────────────────────────────────────────────────────────────────────────────┤
│                              API 网关 (Flask REST API)                        │
├──────────┬──────────┬──────────┬──────────┬──────────┬─────────────────────┤
│  用户认证  │  搜索服务  │  扫描服务  │  资产服务  │  统计服务  │     导出服务        │
├──────────┴──────────┴──────────┴──────────┴──────────┴─────────────────────┤
│                              消息队列 (Redis/Celery)                          │
├─────────────────────────────────────────────────────────────────────────────┤
│        Elasticsearch 集群        │     Redis 缓存     │   GeoIP 数据库       │
├─────────────────────────────────────────────────────────────────────────────┤
│                              分布式扫描节点集群                                  │
└─────────────────────────────────────────────────────────────────────────────┘
```

## 📦 项目结构

```
w12scan/
├── api/                    # API 网关和 REST 接口
│   ├── __init__.py
│   └── gateway.py          # Flask API 应用
├── scanner/                # 分布式扫描引擎
│   ├── __init__.py
│   └── distributed_scanner.py
├── search/                 # 搜索服务
│   ├── __init__.py
│   └── search_service.py   # Elasticsearch 搜索服务
├── fingerprint/            # 指纹识别系统
│   ├── __init__.py
│   └── matcher.py          # 指纹匹配引擎
├── config/                 # 配置管理
│   ├── settings.py         # 配置类
│   └── config.example.yaml # 示例配置
├── deploy/                 # 部署配置
│   ├── docker/
│   │   ├── Dockerfile
│   │   ├── Dockerfile.scanner
│   │   └── docker-compose.yml
│   └── kubernetes/
│       └── w12scan.yaml
├── services/               # 辅助服务
├── utils/                  # 工具函数
└── tests/                  # 测试用例
```

## 🚀 快速开始

### 环境要求
- Python 3.9+
- Docker & Docker Compose
- 至少 8GB RAM (Elasticsearch 需要 2GB+)

### 使用 Docker Compose 部署

```bash
# 克隆项目
git clone https://github.com/example/w12scan.git
cd w12scan

# 复制配置文件
cp config/config.example.yaml config/config.yaml

# 启动服务
cd deploy/docker
docker-compose up -d

# 查看日志
docker-compose logs -f api

# 访问 API
curl http://localhost:8000/health
```

### 本地开发

```bash
# 安装依赖
pip install -r requirements.txt

# 启动 Redis 和 Elasticsearch
docker run -d --name redis -p 6379:6379 redis:7-alpine
docker run -d --name elasticsearch -p 9200:9200 \
  -e "discovery.type=single-node" \
  docker.elastic.co/elasticsearch/elasticsearch:7.17.9

# 启动 API 服务
python -m w12scan.api.gateway

# 启动扫描 Worker (另一个终端)
celery -A w12scan.scanner.distributed_scanner worker --loglevel=info
```

## 📖 API 使用指南

### 认证

```bash
# 获取 JWT Token
curl -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "admin"}'

# 使用 Token
curl http://localhost:8000/api/v1/search?q=port="80" \
  -H "Authorization: Bearer <token>"

# 或使用 API Key
curl http://localhost:8000/api/v1/search?q=port="80" \
  -H "X-API-Key: w12scan_xxxxx"
```

### 搜索 API

```bash
# 基础搜索
curl "http://localhost:8000/api/v1/search?q=title=\"admin\"&page=1&size=20" \
  -H "Authorization: Bearer <token>"

# FOFA 风格查询示例
q=ip="1.1.1.1"                    # IP 精确匹配
q=port="80"                       # 端口匹配
q=title="后台管理"                 # 标题搜索
q=body="password"                 # 页面内容搜索
q=domain="example.com"            # 域名匹配
q=host=".gov.cn"                  # 主机通配符匹配
q=server="nginx"                  # 服务器类型
q=country="CN"                    # 国家代码
q=city="Beijing"                  # 城市
q=cert="Let's Encrypt"            # SSL 证书
q=protocol="https"                # 协议
q=os="Windows"                    # 操作系统
q=banner="SSH"                    # Banner 内容
q=app="WordPress"                 # 应用指纹
q=after="2023-01-01"             # 时间范围

# 组合查询
q=country="CN" && port="443"      # AND 条件
q=server="nginx" || server="apache" # OR 条件
```

### 扫描 API

```bash
# 创建扫描任务
curl -X POST http://localhost:8000/api/v1/scan \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "targets": ["192.168.1.0/24"],
    "scan_type": "quick",
    "ports": "80,443,8080"
  }'

# 查询扫描状态
curl http://localhost:8000/api/v1/scan/<job_id> \
  -H "Authorization: Bearer <token>"
```

### 统计 API

```bash
# 获取总览统计
curl http://localhost:8000/api/v1/stats/overview \
  -H "Authorization: Bearer <token>"

# 端口分布
curl http://localhost:8000/api/v1/stats/ports

# 地理分布
curl http://localhost:8000/api/v1/stats/geo
```

## 🔧 配置说明

### 环境变量

| 变量名 | 说明 | 默认值 |
|--------|------|--------|
| `ES_HOSTS` | Elasticsearch 地址 | `http://localhost:9200` |
| `REDIS_URL` | Redis 地址 | `redis://localhost:6379/0` |
| `CELERY_BROKER` | Celery Broker 地址 | `redis://localhost:6379/1` |
| `SECRET_KEY` | JWT 密钥 | 随机生成 |
| `API_RATE_LIMIT` | API 速率限制 | `100/hour` |
| `SCAN_RATE` | 扫描速率 (pps) | `10000` |
| `LOG_LEVEL` | 日志级别 | `INFO` |

### 配置文件

参考 `config/config.example.yaml` 创建配置文件。

## 🔍 指纹识别

内置支持的应用指纹：

### Web 服务器
- Nginx, Apache, Microsoft IIS, LiteSpeed

### CMS
- WordPress, Drupal, Joomla

### 框架
- Django, Ruby on Rails, Laravel, Spring Boot, Express.js

### 数据库
- MySQL, PostgreSQL, MongoDB, Redis, Elasticsearch

### 网络设备
- Cisco, MikroTik RouterOS

### 其他
- Docker Registry, Kubernetes Dashboard, cPanel, Plesk

### 自定义指纹

```python
from w12scan.fingerprint.matcher import FingerprintMatcher, Fingerprint

matcher = FingerprintMatcher()

# 添加自定义指纹
custom_fp = Fingerprint(
    name="MyApp",
    category="CMS",
    vendor="MyCompany",
    rules=[
        {"type": "body", "regex": r"MyApp v\d+"},
        {"type": "header", "header": "X-Powered-By", "value": "MyApp"}
    ],
    tags=["cms", "custom"]
)
matcher.add_fingerprint(custom_fp)
```

## 📊 性能优化

### Elasticsearch 调优

```yaml
# elasticsearch.yml
cluster.name: w12scan-cluster
node.name: node-1
bootstrap.memory_lock: true
indices.memory.index_buffer_size: 30%
thread_pool.write.queue_size: 1000
```

### 扫描性能

```bash
# 调整系统参数
sysctl -w net.core.rmem_max=8388608
sysctl -w net.core.wmem_max=8388608
sysctl -w net.ipv4.tcp_max_syn_backlog=65535
```

## 🔒 安全建议

1. **更改默认密钥**: 生产环境必须修改 `SECRET_KEY`
2. **启用 HTTPS**: 使用 TLS 加密 API 通信
3. **网络隔离**: 扫描节点应部署在独立网络
4. **访问控制**: 配置防火墙限制 Elasticsearch 和 Redis 访问
5. **审计日志**: 启用操作审计日志

## 🛠️ 开发指南

### 运行测试

```bash
pytest tests/ -v
```

### 代码风格

```bash
# 格式化代码
black w12scan/
isort w12scan/

# 类型检查
mypy w12scan/
```

## 📄 许可证

MIT License

## 🤝 贡献指南

欢迎提交 Issue 和 Pull Request！

1. Fork 本仓库
2. 创建特性分支 (`git checkout -b feature/AmazingFeature`)
3. 提交更改 (`git commit -m 'Add some AmazingFeature'`)
4. 推送到分支 (`git push origin feature/AmazingFeature`)
5. 创建 Pull Request

## 📞 联系方式

- 项目主页: https://github.com/example/w12scan
- 问题反馈: https://github.com/example/w12scan/issues
