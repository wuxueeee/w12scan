"""
W12Scan Configuration Module
Centralized configuration management for all components
"""
import os
from dataclasses import dataclass, field
from typing import List, Optional, Dict
from pathlib import Path
import yaml
import json


@dataclass
class ElasticsearchConfig:
    """Elasticsearch configuration"""
    hosts: List[str] = field(default_factory=lambda: ["http://localhost:9200"])
    username: Optional[str] = None
    password: Optional[str] = None
    index_prefix: str = "w12scan"
    shards: int = 5
    replicas: int = 1
    refresh_interval: str = "30s"
    max_result_window: int = 10000
    
    @classmethod
    def from_env(cls) -> "ElasticsearchConfig":
        return cls(
            hosts=os.environ.get("ES_HOSTS", "http://localhost:9200").split(","),
            username=os.environ.get("ES_USERNAME"),
            password=os.environ.get("ES_PASSWORD"),
            index_prefix=os.environ.get("ES_INDEX_PREFIX", "w12scan"),
            shards=int(os.environ.get("ES_SHARDS", "5")),
            replicas=int(os.environ.get("ES_REPLICAS", "1")),
        )


@dataclass
class RedisConfig:
    """Redis configuration"""
    url: str = "redis://localhost:6379/0"
    max_connections: int = 100
    socket_timeout: int = 5
    socket_connect_timeout: int = 5
    
    @classmethod
    def from_env(cls) -> "RedisConfig":
        return cls(
            url=os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
            max_connections=int(os.environ.get("REDIS_MAX_CONNECTIONS", "100")),
        )


@dataclass
class CeleryConfig:
    """Celery configuration"""
    broker_url: str = "redis://localhost:6379/1"
    result_backend: str = "redis://localhost:6379/2"
    task_serializer: str = "json"
    result_serializer: str = "json"
    accept_content: List[str] = field(default_factory=lambda: ["json"])
    timezone: str = "UTC"
    task_time_limit: int = 300
    task_soft_time_limit: int = 240
    worker_concurrency: int = 8
    worker_prefetch_multiplier: int = 4
    
    @classmethod
    def from_env(cls) -> "CeleryConfig":
        return cls(
            broker_url=os.environ.get("CELERY_BROKER", "redis://localhost:6379/1"),
            result_backend=os.environ.get("CELERY_RESULT_BACKEND", "redis://localhost:6379/2"),
            worker_concurrency=int(os.environ.get("CELERY_CONCURRENCY", "8")),
        )


@dataclass
class ScannerConfig:
    """Scanner configuration"""
    # Port scanning
    default_ports: str = "21,22,23,25,80,110,143,443,445,993,995,1433,1521,3306,3389,5432,5900,6379,8080,8443,9200,27017"
    full_scan_ports: str = "1-65535"
    scan_rate: int = 10000
    scan_timeout: int = 300
    
    # Service detection
    service_detect_timeout: int = 10
    banner_grab_timeout: int = 5
    http_timeout: int = 10
    
    # Fingerprinting
    fingerprint_db_path: str = ""
    enable_version_detection: bool = True
    
    # Rate limiting
    max_concurrent_scans: int = 100
    max_targets_per_scan: int = 256
    
    @classmethod
    def from_env(cls) -> "ScannerConfig":
        return cls(
            scan_rate=int(os.environ.get("SCAN_RATE", "10000")),
            scan_timeout=int(os.environ.get("SCAN_TIMEOUT", "300")),
            max_concurrent_scans=int(os.environ.get("MAX_CONCURRENT_SCANS", "100")),
        )


@dataclass
class APIConfig:
    """API configuration"""
    host: str = "0.0.0.0"
    port: int = 8000
    debug: bool = False
    secret_key: str = "w12scan-secret-key-change-in-production"
    jwt_expiration_hours: int = 24
    rate_limit: str = "100/hour"
    max_page_size: int = 100
    max_export_size: int = 10000
    cors_origins: List[str] = field(default_factory=lambda: ["*"])
    
    @classmethod
    def from_env(cls) -> "APIConfig":
        return cls(
            host=os.environ.get("API_HOST", "0.0.0.0"),
            port=int(os.environ.get("PORT", os.environ.get("WORKER_1", "8000"))),
            debug=os.environ.get("DEBUG", "false").lower() == "true",
            secret_key=os.environ.get("SECRET_KEY", "w12scan-secret-key-change-in-production"),
            jwt_expiration_hours=int(os.environ.get("JWT_EXPIRATION_HOURS", "24")),
            rate_limit=os.environ.get("API_RATE_LIMIT", "100/hour"),
        )


@dataclass
class GeoIPConfig:
    """GeoIP configuration"""
    enabled: bool = True
    database_path: str = "/var/lib/GeoIP/GeoLite2-City.mmdb"
    asn_database_path: str = "/var/lib/GeoIP/GeoLite2-ASN.mmdb"
    
    @classmethod
    def from_env(cls) -> "GeoIPConfig":
        return cls(
            enabled=os.environ.get("GEOIP_ENABLED", "true").lower() == "true",
            database_path=os.environ.get("GEOIP_DB_PATH", "/var/lib/GeoIP/GeoLite2-City.mmdb"),
            asn_database_path=os.environ.get("GEOIP_ASN_DB_PATH", "/var/lib/GeoIP/GeoLite2-ASN.mmdb"),
        )


@dataclass
class LoggingConfig:
    """Logging configuration"""
    level: str = "INFO"
    format: str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    file_path: Optional[str] = None
    max_bytes: int = 10485760  # 10MB
    backup_count: int = 5
    
    @classmethod
    def from_env(cls) -> "LoggingConfig":
        return cls(
            level=os.environ.get("LOG_LEVEL", "INFO"),
            file_path=os.environ.get("LOG_FILE"),
        )


@dataclass
class W12ScanConfig:
    """Main configuration class"""
    elasticsearch: ElasticsearchConfig = field(default_factory=ElasticsearchConfig)
    redis: RedisConfig = field(default_factory=RedisConfig)
    celery: CeleryConfig = field(default_factory=CeleryConfig)
    scanner: ScannerConfig = field(default_factory=ScannerConfig)
    api: APIConfig = field(default_factory=APIConfig)
    geoip: GeoIPConfig = field(default_factory=GeoIPConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    
    @classmethod
    def from_env(cls) -> "W12ScanConfig":
        """Load configuration from environment variables"""
        return cls(
            elasticsearch=ElasticsearchConfig.from_env(),
            redis=RedisConfig.from_env(),
            celery=CeleryConfig.from_env(),
            scanner=ScannerConfig.from_env(),
            api=APIConfig.from_env(),
            geoip=GeoIPConfig.from_env(),
            logging=LoggingConfig.from_env(),
        )
    
    @classmethod
    def from_file(cls, filepath: str) -> "W12ScanConfig":
        """Load configuration from YAML or JSON file"""
        path = Path(filepath)
        if not path.exists():
            raise FileNotFoundError(f"Configuration file not found: {filepath}")
        
        with open(path, 'r') as f:
            if path.suffix in ['.yaml', '.yml']:
                data = yaml.safe_load(f)
            else:
                data = json.load(f)
        
        return cls(
            elasticsearch=ElasticsearchConfig(**data.get('elasticsearch', {})),
            redis=RedisConfig(**data.get('redis', {})),
            celery=CeleryConfig(**data.get('celery', {})),
            scanner=ScannerConfig(**data.get('scanner', {})),
            api=APIConfig(**data.get('api', {})),
            geoip=GeoIPConfig(**data.get('geoip', {})),
            logging=LoggingConfig(**data.get('logging', {})),
        )
    
    def to_dict(self) -> Dict:
        """Convert configuration to dictionary"""
        from dataclasses import asdict
        return asdict(self)
    
    def save(self, filepath: str):
        """Save configuration to file"""
        path = Path(filepath)
        data = self.to_dict()
        
        with open(path, 'w') as f:
            if path.suffix in ['.yaml', '.yml']:
                yaml.dump(data, f, default_flow_style=False)
            else:
                json.dump(data, f, indent=2)


# Global configuration instance
_config: Optional[W12ScanConfig] = None


def get_config() -> W12ScanConfig:
    """Get global configuration instance"""
    global _config
    if _config is None:
        config_file = os.environ.get("W12SCAN_CONFIG")
        if config_file and Path(config_file).exists():
            _config = W12ScanConfig.from_file(config_file)
        else:
            _config = W12ScanConfig.from_env()
    return _config


def reload_config():
    """Reload configuration"""
    global _config
    _config = None
    return get_config()
