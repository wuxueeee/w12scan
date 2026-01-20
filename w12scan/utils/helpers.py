"""
Utility functions for W12Scan
"""
import re
import socket
import struct
import ipaddress
import hashlib
from typing import List, Tuple, Optional, Dict
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


def validate_ip(ip: str) -> bool:
    """Validate IP address"""
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def validate_cidr(cidr: str) -> bool:
    """Validate CIDR notation"""
    try:
        ipaddress.ip_network(cidr, strict=False)
        return True
    except ValueError:
        return False


def expand_cidr(cidr: str, max_hosts: int = 65536) -> List[str]:
    """Expand CIDR notation to list of IPs"""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        hosts = list(network.hosts())[:max_hosts]
        return [str(ip) for ip in hosts]
    except ValueError:
        return []


def parse_port_range(port_spec: str) -> List[int]:
    """Parse port specification to list of ports
    
    Examples:
    - "80" -> [80]
    - "80,443" -> [80, 443]
    - "80-100" -> [80, 81, ..., 100]
    - "80,443,8000-8080" -> [80, 443, 8000, ..., 8080]
    """
    ports = set()
    
    for part in port_spec.split(','):
        part = part.strip()
        if '-' in part:
            try:
                start, end = map(int, part.split('-'))
                ports.update(range(start, min(end + 1, 65536)))
            except ValueError:
                continue
        else:
            try:
                port = int(part)
                if 1 <= port <= 65535:
                    ports.add(port)
            except ValueError:
                continue
    
    return sorted(ports)


def is_private_ip(ip: str) -> bool:
    """Check if IP is private"""
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private
    except ValueError:
        return False


def is_reserved_ip(ip: str) -> bool:
    """Check if IP is reserved"""
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_reserved or ip_obj.is_loopback or ip_obj.is_multicast
    except ValueError:
        return True


def ip_to_int(ip: str) -> int:
    """Convert IP address to integer"""
    try:
        return int(ipaddress.ip_address(ip))
    except ValueError:
        return 0


def int_to_ip(ip_int: int) -> str:
    """Convert integer to IP address"""
    try:
        return str(ipaddress.ip_address(ip_int))
    except ValueError:
        return ""


def extract_domain(url: str) -> Optional[str]:
    """Extract domain from URL"""
    import urllib.parse
    
    try:
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        parsed = urllib.parse.urlparse(url)
        return parsed.netloc.split(':')[0]
    except Exception:
        return None


def extract_title(html: str) -> str:
    """Extract title from HTML content"""
    match = re.search(r'<title[^>]*>([^<]+)</title>', html, re.IGNORECASE | re.DOTALL)
    if match:
        title = match.group(1).strip()
        # Clean up whitespace
        title = re.sub(r'\s+', ' ', title)
        return title[:200]  # Limit length
    return ""


def calculate_hash(data: bytes, algorithm: str = 'md5') -> str:
    """Calculate hash of data"""
    if algorithm == 'md5':
        return hashlib.md5(data).hexdigest()
    elif algorithm == 'sha1':
        return hashlib.sha1(data).hexdigest()
    elif algorithm == 'sha256':
        return hashlib.sha256(data).hexdigest()
    else:
        raise ValueError(f"Unsupported algorithm: {algorithm}")


def calculate_favicon_hash(icon_data: bytes) -> int:
    """Calculate favicon hash (FOFA compatible using mmh3)"""
    try:
        import mmh3
        import base64
        b64_data = base64.b64encode(icon_data)
        return mmh3.hash(b64_data)
    except ImportError:
        # Fallback to simple hash
        return int(hashlib.md5(icon_data).hexdigest()[:8], 16)


def parse_http_headers(header_str: str) -> Dict[str, str]:
    """Parse HTTP headers string to dictionary"""
    headers = {}
    for line in header_str.split('\r\n'):
        if ':' in line:
            key, value = line.split(':', 1)
            headers[key.strip().lower()] = value.strip()
    return headers


def normalize_banner(banner: str) -> str:
    """Normalize banner for comparison"""
    # Remove non-printable characters
    banner = ''.join(c for c in banner if c.isprintable() or c in '\r\n\t')
    # Normalize whitespace
    banner = re.sub(r'\s+', ' ', banner)
    return banner.strip()[:4096]


def sanitize_string(s: str, max_length: int = 1000) -> str:
    """Sanitize string for storage"""
    if not s:
        return ""
    # Remove null bytes
    s = s.replace('\x00', '')
    # Remove control characters except newlines and tabs
    s = ''.join(c for c in s if c.isprintable() or c in '\r\n\t')
    return s[:max_length]


def format_timestamp(dt: datetime = None, iso: bool = True) -> str:
    """Format timestamp"""
    if dt is None:
        dt = datetime.utcnow()
    if iso:
        return dt.isoformat() + 'Z'
    return dt.strftime('%Y-%m-%d %H:%M:%S')


def parse_timestamp(ts: str) -> Optional[datetime]:
    """Parse timestamp string"""
    formats = [
        '%Y-%m-%dT%H:%M:%S.%fZ',
        '%Y-%m-%dT%H:%M:%SZ',
        '%Y-%m-%dT%H:%M:%S',
        '%Y-%m-%d %H:%M:%S',
        '%Y-%m-%d',
    ]
    
    for fmt in formats:
        try:
            return datetime.strptime(ts, fmt)
        except ValueError:
            continue
    return None


def get_common_ports() -> str:
    """Get common port list for quick scanning"""
    return ",".join(map(str, [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
        993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080,
        8443, 9200, 27017
    ]))


def get_web_ports() -> str:
    """Get web-related ports"""
    return ",".join(map(str, [
        80, 81, 443, 8000, 8001, 8008, 8080, 8081, 8443, 8888,
        9000, 9090, 9443, 10000
    ]))


def chunk_list(lst: list, chunk_size: int) -> List[list]:
    """Split list into chunks"""
    return [lst[i:i + chunk_size] for i in range(0, len(lst), chunk_size)]


def merge_dicts(base: Dict, update: Dict) -> Dict:
    """Deep merge two dictionaries"""
    result = base.copy()
    for key, value in update.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = merge_dicts(result[key], value)
        else:
            result[key] = value
    return result


class RateLimiter:
    """Simple rate limiter"""
    
    def __init__(self, max_requests: int, time_window: int = 60):
        self.max_requests = max_requests
        self.time_window = time_window
        self.requests: Dict[str, List[float]] = {}
    
    def is_allowed(self, key: str) -> bool:
        """Check if request is allowed"""
        import time
        now = time.time()
        
        if key not in self.requests:
            self.requests[key] = []
        
        # Remove old requests
        self.requests[key] = [
            t for t in self.requests[key]
            if now - t < self.time_window
        ]
        
        if len(self.requests[key]) >= self.max_requests:
            return False
        
        self.requests[key].append(now)
        return True
    
    def get_remaining(self, key: str) -> int:
        """Get remaining requests"""
        if key not in self.requests:
            return self.max_requests
        return max(0, self.max_requests - len(self.requests[key]))


def setup_logging(level: str = "INFO", log_file: str = None):
    """Setup logging configuration"""
    log_level = getattr(logging, level.upper(), logging.INFO)
    
    handlers = [logging.StreamHandler()]
    
    if log_file:
        from logging.handlers import RotatingFileHandler
        file_handler = RotatingFileHandler(
            log_file,
            maxBytes=10*1024*1024,  # 10MB
            backupCount=5
        )
        handlers.append(file_handler)
    
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=handlers
    )
