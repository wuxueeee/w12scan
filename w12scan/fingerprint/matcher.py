"""
Fingerprint Detection System for W12Scan
Identifies web applications, frameworks, CMS, and technologies
"""
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Set, Tuple
from enum import Enum
import re
import hashlib
import json
import logging

logger = logging.getLogger(__name__)


class MatchType(Enum):
    """Fingerprint match types"""
    KEYWORD = "keyword"
    REGEX = "regex"
    MD5 = "md5"
    HEADER = "header"
    FAVICON = "favicon"
    TITLE = "title"
    BODY = "body"
    BANNER = "banner"
    PORT = "port"
    CERT = "cert"


@dataclass
class Fingerprint:
    """Fingerprint definition"""
    name: str
    category: str
    vendor: str = ""
    version_regex: str = ""
    cpe: str = ""
    tags: List[str] = field(default_factory=list)
    rules: List[Dict] = field(default_factory=list)
    confidence: int = 100
    
    def to_dict(self) -> Dict:
        return {
            'name': self.name,
            'category': self.category,
            'vendor': self.vendor,
            'cpe': self.cpe,
            'tags': self.tags,
            'confidence': self.confidence
        }


@dataclass
class MatchResult:
    """Fingerprint match result"""
    fingerprint: str
    category: str
    vendor: str = ""
    version: str = ""
    cpe: str = ""
    confidence: int = 100
    matched_by: str = ""
    tags: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict:
        return {
            'name': self.fingerprint,
            'category': self.category,
            'vendor': self.vendor,
            'version': self.version,
            'cpe': self.cpe,
            'confidence': self.confidence,
            'matched_by': self.matched_by,
            'tags': self.tags
        }


class FingerprintMatcher:
    """Fingerprint matching engine"""
    
    def __init__(self, fingerprint_db: List[Fingerprint] = None):
        self.fingerprints: List[Fingerprint] = fingerprint_db or []
        if not self.fingerprints:
            self._load_default_fingerprints()
        
        # Build indexes for faster matching
        self._header_index: Dict[str, List[Fingerprint]] = {}
        self._port_index: Dict[int, List[Fingerprint]] = {}
        self._keyword_index: Dict[str, List[Fingerprint]] = {}
        self._build_indexes()
    
    def _build_indexes(self):
        """Build indexes for efficient matching"""
        for fp in self.fingerprints:
            for rule in fp.rules:
                match_type = rule.get('type')
                value = rule.get('value', '')
                
                if match_type == 'header':
                    header_name = rule.get('header', '').lower()
                    if header_name not in self._header_index:
                        self._header_index[header_name] = []
                    self._header_index[header_name].append(fp)
                
                elif match_type == 'port':
                    port = int(value)
                    if port not in self._port_index:
                        self._port_index[port] = []
                    self._port_index[port].append(fp)
                
                elif match_type == 'keyword':
                    keyword = value.lower()
                    if keyword not in self._keyword_index:
                        self._keyword_index[keyword] = []
                    self._keyword_index[keyword].append(fp)
    
    def _load_default_fingerprints(self):
        """Load default fingerprint database"""
        self.fingerprints = [
            # Web Servers
            Fingerprint(
                name="Nginx",
                category="Web Server",
                vendor="Nginx Inc",
                cpe="cpe:/a:nginx:nginx",
                version_regex=r"nginx/(\d+\.\d+\.?\d*)",
                rules=[
                    {"type": "header", "header": "Server", "value": "nginx"},
                    {"type": "banner", "value": "nginx"}
                ],
                tags=["webserver", "proxy"]
            ),
            Fingerprint(
                name="Apache",
                category="Web Server",
                vendor="Apache Software Foundation",
                cpe="cpe:/a:apache:http_server",
                version_regex=r"Apache/(\d+\.\d+\.?\d*)",
                rules=[
                    {"type": "header", "header": "Server", "value": "Apache"},
                    {"type": "banner", "value": "Apache"}
                ],
                tags=["webserver"]
            ),
            Fingerprint(
                name="Microsoft IIS",
                category="Web Server",
                vendor="Microsoft",
                cpe="cpe:/a:microsoft:iis",
                version_regex=r"IIS/(\d+\.?\d*)",
                rules=[
                    {"type": "header", "header": "Server", "value": "Microsoft-IIS"},
                    {"type": "header", "header": "X-Powered-By", "value": "ASP.NET"}
                ],
                tags=["webserver", "microsoft"]
            ),
            Fingerprint(
                name="LiteSpeed",
                category="Web Server",
                vendor="LiteSpeed Technologies",
                cpe="cpe:/a:litespeedtech:litespeed_web_server",
                version_regex=r"LiteSpeed/(\d+\.\d+\.?\d*)",
                rules=[
                    {"type": "header", "header": "Server", "value": "LiteSpeed"}
                ],
                tags=["webserver"]
            ),
            
            # CMS
            Fingerprint(
                name="WordPress",
                category="CMS",
                vendor="WordPress Foundation",
                cpe="cpe:/a:wordpress:wordpress",
                version_regex=r"WordPress\s*(\d+\.\d+\.?\d*)",
                rules=[
                    {"type": "body", "regex": r"/wp-content/"},
                    {"type": "body", "regex": r"/wp-includes/"},
                    {"type": "body", "regex": r'<meta name="generator" content="WordPress'},
                    {"type": "header", "header": "X-Powered-By", "value": "WordPress"}
                ],
                tags=["cms", "blog"]
            ),
            Fingerprint(
                name="Drupal",
                category="CMS",
                vendor="Drupal",
                cpe="cpe:/a:drupal:drupal",
                version_regex=r"Drupal\s*(\d+\.?\d*)",
                rules=[
                    {"type": "body", "regex": r'Drupal\.settings'},
                    {"type": "body", "regex": r'/sites/default/files/'},
                    {"type": "header", "header": "X-Generator", "value": "Drupal"}
                ],
                tags=["cms"]
            ),
            Fingerprint(
                name="Joomla",
                category="CMS",
                vendor="Open Source Matters",
                cpe="cpe:/a:joomla:joomla",
                version_regex=r"Joomla!\s*(\d+\.\d+\.?\d*)",
                rules=[
                    {"type": "body", "regex": r'/media/jui/'},
                    {"type": "body", "regex": r'<meta name="generator" content="Joomla'},
                    {"type": "body", "regex": r'/administrator/'}
                ],
                tags=["cms"]
            ),
            
            # Frameworks
            Fingerprint(
                name="Django",
                category="Framework",
                vendor="Django Software Foundation",
                cpe="cpe:/a:djangoproject:django",
                rules=[
                    {"type": "header", "header": "X-Frame-Options", "value": "SAMEORIGIN"},
                    {"type": "body", "regex": r"csrfmiddlewaretoken"},
                    {"type": "body", "regex": r'__admin_media_prefix__'}
                ],
                tags=["framework", "python"]
            ),
            Fingerprint(
                name="Ruby on Rails",
                category="Framework",
                vendor="Rails Core Team",
                cpe="cpe:/a:rubyonrails:rails",
                version_regex=r"Rails\s*(\d+\.\d+\.?\d*)",
                rules=[
                    {"type": "header", "header": "X-Powered-By", "value": "Phusion Passenger"},
                    {"type": "body", "regex": r'data-turbolinks-track'},
                    {"type": "header", "header": "X-Runtime", "value": r"\d+"}
                ],
                tags=["framework", "ruby"]
            ),
            Fingerprint(
                name="Laravel",
                category="Framework",
                vendor="Laravel",
                cpe="cpe:/a:laravel:laravel",
                rules=[
                    {"type": "header", "header": "Set-Cookie", "value": "laravel_session"},
                    {"type": "body", "regex": r'Laravel'},
                    {"type": "header", "header": "X-Powered-By", "value": "PHP"}
                ],
                tags=["framework", "php"]
            ),
            Fingerprint(
                name="Spring Boot",
                category="Framework",
                vendor="VMware",
                cpe="cpe:/a:vmware:spring_boot",
                rules=[
                    {"type": "body", "regex": r"Whitelabel Error Page"},
                    {"type": "header", "header": "X-Application-Context", "value": ".*"},
                    {"type": "body", "regex": r"There was an unexpected error"}
                ],
                tags=["framework", "java"]
            ),
            Fingerprint(
                name="Express.js",
                category="Framework",
                vendor="OpenJS Foundation",
                cpe="cpe:/a:expressjs:express",
                rules=[
                    {"type": "header", "header": "X-Powered-By", "value": "Express"}
                ],
                tags=["framework", "nodejs", "javascript"]
            ),
            
            # Databases
            Fingerprint(
                name="MySQL",
                category="Database",
                vendor="Oracle",
                cpe="cpe:/a:mysql:mysql",
                version_regex=r"(\d+\.\d+\.?\d*)-",
                rules=[
                    {"type": "port", "value": "3306"},
                    {"type": "banner", "regex": r"mysql|MariaDB"}
                ],
                tags=["database", "rdbms"]
            ),
            Fingerprint(
                name="PostgreSQL",
                category="Database",
                vendor="PostgreSQL Global Development Group",
                cpe="cpe:/a:postgresql:postgresql",
                rules=[
                    {"type": "port", "value": "5432"},
                    {"type": "banner", "regex": r"PostgreSQL"}
                ],
                tags=["database", "rdbms"]
            ),
            Fingerprint(
                name="MongoDB",
                category="Database",
                vendor="MongoDB Inc",
                cpe="cpe:/a:mongodb:mongodb",
                rules=[
                    {"type": "port", "value": "27017"},
                    {"type": "banner", "regex": r"MongoDB|mongod"}
                ],
                tags=["database", "nosql"]
            ),
            Fingerprint(
                name="Redis",
                category="Database",
                vendor="Redis Labs",
                cpe="cpe:/a:redislabs:redis",
                version_regex=r"redis_version:(\d+\.\d+\.?\d*)",
                rules=[
                    {"type": "port", "value": "6379"},
                    {"type": "banner", "regex": r"REDIS|redis_version"}
                ],
                tags=["database", "cache", "nosql"]
            ),
            Fingerprint(
                name="Elasticsearch",
                category="Database",
                vendor="Elastic",
                cpe="cpe:/a:elasticsearch:elasticsearch",
                version_regex=r'"version"\s*:\s*{\s*"number"\s*:\s*"(\d+\.\d+\.?\d*)"',
                rules=[
                    {"type": "port", "value": "9200"},
                    {"type": "body", "regex": r'"cluster_name"'},
                    {"type": "body", "regex": r'"tagline"\s*:\s*"You Know, for Search"'}
                ],
                tags=["database", "search"]
            ),
            
            # Network Services
            Fingerprint(
                name="OpenSSH",
                category="Service",
                vendor="OpenBSD",
                cpe="cpe:/a:openbsd:openssh",
                version_regex=r"OpenSSH[_\s](\d+\.\d+\.?\d*)",
                rules=[
                    {"type": "port", "value": "22"},
                    {"type": "banner", "regex": r"SSH-.*OpenSSH"}
                ],
                tags=["service", "ssh"]
            ),
            Fingerprint(
                name="vsftpd",
                category="Service",
                vendor="vsftpd",
                cpe="cpe:/a:vsftpd:vsftpd",
                version_regex=r"vsftpd\s*(\d+\.\d+\.?\d*)",
                rules=[
                    {"type": "port", "value": "21"},
                    {"type": "banner", "regex": r"vsftpd"}
                ],
                tags=["service", "ftp"]
            ),
            Fingerprint(
                name="ProFTPD",
                category="Service",
                vendor="ProFTPD",
                cpe="cpe:/a:proftpd:proftpd",
                version_regex=r"ProFTPD\s*(\d+\.\d+\.?\d*)",
                rules=[
                    {"type": "port", "value": "21"},
                    {"type": "banner", "regex": r"ProFTPD"}
                ],
                tags=["service", "ftp"]
            ),
            
            # Security/WAF
            Fingerprint(
                name="Cloudflare",
                category="CDN/WAF",
                vendor="Cloudflare",
                cpe="cpe:/a:cloudflare:cloudflare",
                rules=[
                    {"type": "header", "header": "Server", "value": "cloudflare"},
                    {"type": "header", "header": "CF-RAY", "value": ".*"}
                ],
                tags=["cdn", "waf", "proxy"]
            ),
            Fingerprint(
                name="AWS CloudFront",
                category="CDN",
                vendor="Amazon",
                cpe="cpe:/a:amazon:cloudfront",
                rules=[
                    {"type": "header", "header": "X-Amz-Cf-Id", "value": ".*"},
                    {"type": "header", "header": "Server", "value": "CloudFront"}
                ],
                tags=["cdn", "aws"]
            ),
            
            # Load Balancers/Proxies
            Fingerprint(
                name="HAProxy",
                category="Load Balancer",
                vendor="HAProxy Technologies",
                cpe="cpe:/a:haproxy:haproxy",
                rules=[
                    {"type": "header", "header": "Server", "value": "HAProxy"}
                ],
                tags=["proxy", "loadbalancer"]
            ),
            
            # Container/DevOps
            Fingerprint(
                name="Docker Registry",
                category="Container",
                vendor="Docker",
                cpe="cpe:/a:docker:registry",
                rules=[
                    {"type": "header", "header": "Docker-Distribution-Api-Version", "value": ".*"},
                    {"type": "body", "regex": r'"docker-registry"'}
                ],
                tags=["container", "docker"]
            ),
            Fingerprint(
                name="Kubernetes Dashboard",
                category="Container",
                vendor="Kubernetes",
                cpe="cpe:/a:kubernetes:dashboard",
                rules=[
                    {"type": "title", "value": "Kubernetes Dashboard"},
                    {"type": "body", "regex": r"kubernetes-dashboard"}
                ],
                tags=["container", "kubernetes"]
            ),
            
            # Control Panels
            Fingerprint(
                name="cPanel",
                category="Control Panel",
                vendor="cPanel",
                cpe="cpe:/a:cpanel:cpanel",
                rules=[
                    {"type": "port", "value": "2082"},
                    {"type": "port", "value": "2083"},
                    {"type": "body", "regex": r"cPanel"},
                    {"type": "header", "header": "Server", "value": "cpsrvd"}
                ],
                tags=["controlpanel", "hosting"]
            ),
            Fingerprint(
                name="Plesk",
                category="Control Panel",
                vendor="Plesk",
                cpe="cpe:/a:plesk:plesk",
                rules=[
                    {"type": "port", "value": "8443"},
                    {"type": "body", "regex": r"Plesk"},
                    {"type": "title", "value": "Plesk"}
                ],
                tags=["controlpanel", "hosting"]
            ),
            
            # Network Devices
            Fingerprint(
                name="Cisco",
                category="Network Device",
                vendor="Cisco",
                cpe="cpe:/h:cisco",
                rules=[
                    {"type": "banner", "regex": r"Cisco"},
                    {"type": "body", "regex": r"Cisco Systems"}
                ],
                tags=["network", "router"]
            ),
            Fingerprint(
                name="MikroTik RouterOS",
                category="Network Device",
                vendor="MikroTik",
                cpe="cpe:/o:mikrotik:routeros",
                version_regex=r"RouterOS\s*(\d+\.\d+\.?\d*)",
                rules=[
                    {"type": "title", "value": "RouterOS"},
                    {"type": "banner", "regex": r"MikroTik"}
                ],
                tags=["network", "router"]
            ),
            
            # Mail Servers
            Fingerprint(
                name="Postfix",
                category="Mail Server",
                vendor="Postfix",
                cpe="cpe:/a:postfix:postfix",
                rules=[
                    {"type": "port", "value": "25"},
                    {"type": "banner", "regex": r"Postfix"}
                ],
                tags=["mail", "smtp"]
            ),
            Fingerprint(
                name="Microsoft Exchange",
                category="Mail Server",
                vendor="Microsoft",
                cpe="cpe:/a:microsoft:exchange_server",
                rules=[
                    {"type": "body", "regex": r"Microsoft Exchange"},
                    {"type": "body", "regex": r"/owa/"},
                    {"type": "title", "value": "Outlook Web App"}
                ],
                tags=["mail", "microsoft"]
            ),
        ]
    
    def match(self, banner: str = "", header: str = "", body: str = "",
              title: str = "", port: int = None, cert: Dict = None,
              favicon_hash: str = "") -> List[Dict]:
        """
        Match fingerprints against provided data
        
        Returns list of matched fingerprints with confidence scores
        """
        matches: List[MatchResult] = []
        seen: Set[str] = set()
        
        # Normalize inputs
        banner_lower = banner.lower() if banner else ""
        header_lower = header.lower() if header else ""
        body_lower = body.lower() if body else ""
        title_lower = title.lower() if title else ""
        
        for fp in self.fingerprints:
            if fp.name in seen:
                continue
            
            matched = False
            matched_by = []
            version = ""
            
            for rule in fp.rules:
                rule_type = rule.get('type', '')
                rule_value = rule.get('value', '')
                is_regex = 'regex' in rule
                pattern = rule.get('regex', rule_value)
                
                match_found = False
                
                if rule_type == 'banner':
                    if is_regex:
                        if re.search(pattern, banner, re.IGNORECASE):
                            match_found = True
                    elif rule_value.lower() in banner_lower:
                        match_found = True
                    if match_found:
                        matched_by.append('banner')
                
                elif rule_type == 'header':
                    header_name = rule.get('header', '').lower()
                    if is_regex:
                        if re.search(pattern, header, re.IGNORECASE):
                            match_found = True
                    elif rule_value.lower() in header_lower:
                        match_found = True
                    if match_found:
                        matched_by.append(f'header:{header_name}')
                
                elif rule_type == 'body':
                    if is_regex:
                        if re.search(pattern, body, re.IGNORECASE):
                            match_found = True
                    elif rule_value.lower() in body_lower:
                        match_found = True
                    if match_found:
                        matched_by.append('body')
                
                elif rule_type == 'title':
                    if is_regex:
                        if re.search(pattern, title, re.IGNORECASE):
                            match_found = True
                    elif rule_value.lower() in title_lower:
                        match_found = True
                    if match_found:
                        matched_by.append('title')
                
                elif rule_type == 'port':
                    if port and str(port) == str(rule_value):
                        match_found = True
                        matched_by.append('port')
                
                elif rule_type == 'favicon':
                    if favicon_hash and favicon_hash == rule_value:
                        match_found = True
                        matched_by.append('favicon')
                
                elif rule_type == 'cert':
                    if cert:
                        cert_str = json.dumps(cert).lower()
                        if rule_value.lower() in cert_str:
                            match_found = True
                            matched_by.append('cert')
                
                if match_found:
                    matched = True
            
            if matched:
                # Extract version if possible
                if fp.version_regex:
                    version = self._extract_version(
                        fp.version_regex,
                        banner + header + body
                    )
                
                # Calculate confidence based on number of matched rules
                confidence = min(100, fp.confidence * len(matched_by) // len(fp.rules))
                
                result = MatchResult(
                    fingerprint=fp.name,
                    category=fp.category,
                    vendor=fp.vendor,
                    version=version,
                    cpe=self._build_cpe(fp.cpe, version),
                    confidence=confidence,
                    matched_by=','.join(matched_by),
                    tags=fp.tags
                )
                matches.append(result)
                seen.add(fp.name)
        
        # Sort by confidence
        matches.sort(key=lambda x: x.confidence, reverse=True)
        
        return [m.to_dict() for m in matches]
    
    def _extract_version(self, pattern: str, text: str) -> str:
        """Extract version using regex pattern"""
        try:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                return match.group(1)
        except Exception:
            pass
        return ""
    
    def _build_cpe(self, cpe_template: str, version: str) -> str:
        """Build CPE string with version"""
        if not cpe_template:
            return ""
        if version:
            return f"{cpe_template}:{version}"
        return cpe_template
    
    def add_fingerprint(self, fingerprint: Fingerprint):
        """Add a new fingerprint to the database"""
        self.fingerprints.append(fingerprint)
        self._build_indexes()
    
    def load_fingerprints_from_file(self, filepath: str):
        """Load fingerprints from JSON file"""
        try:
            with open(filepath, 'r') as f:
                data = json.load(f)
                for item in data:
                    fp = Fingerprint(**item)
                    self.fingerprints.append(fp)
            self._build_indexes()
        except Exception as e:
            logger.error(f"Failed to load fingerprints from {filepath}: {e}")
    
    def export_fingerprints(self, filepath: str):
        """Export fingerprints to JSON file"""
        data = []
        for fp in self.fingerprints:
            data.append({
                'name': fp.name,
                'category': fp.category,
                'vendor': fp.vendor,
                'version_regex': fp.version_regex,
                'cpe': fp.cpe,
                'tags': fp.tags,
                'rules': fp.rules,
                'confidence': fp.confidence
            })
        
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2)


class FaviconHasher:
    """Favicon hash calculator for fingerprinting"""
    
    @staticmethod
    def calculate_mmh3(icon_data: bytes) -> int:
        """Calculate MurmurHash3 for favicon (FOFA compatible)"""
        try:
            import mmh3
            import base64
            b64_data = base64.b64encode(icon_data)
            return mmh3.hash(b64_data)
        except ImportError:
            # Fallback to simple hash
            return int(hashlib.md5(icon_data).hexdigest()[:8], 16)
    
    @staticmethod
    def calculate_md5(icon_data: bytes) -> str:
        """Calculate MD5 hash for favicon"""
        return hashlib.md5(icon_data).hexdigest()


class BannerParser:
    """Parse service banners for additional information"""
    
    @staticmethod
    def parse_http_banner(banner: str) -> Dict:
        """Parse HTTP response banner"""
        result = {
            'server': '',
            'powered_by': '',
            'content_type': '',
            'headers': {}
        }
        
        lines = banner.split('\r\n')
        for line in lines:
            if ':' in line:
                key, value = line.split(':', 1)
                key = key.strip().lower()
                value = value.strip()
                result['headers'][key] = value
                
                if key == 'server':
                    result['server'] = value
                elif key == 'x-powered-by':
                    result['powered_by'] = value
                elif key == 'content-type':
                    result['content_type'] = value
        
        return result
    
    @staticmethod
    def parse_ssh_banner(banner: str) -> Dict:
        """Parse SSH banner"""
        result = {'version': '', 'software': '', 'os': ''}
        
        # SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1
        match = re.match(r'SSH-(\d+\.\d+)-(.+)', banner)
        if match:
            result['version'] = match.group(1)
            software = match.group(2)
            result['software'] = software
            
            if 'ubuntu' in software.lower():
                result['os'] = 'Ubuntu'
            elif 'debian' in software.lower():
                result['os'] = 'Debian'
            elif 'centos' in software.lower():
                result['os'] = 'CentOS'
        
        return result
    
    @staticmethod
    def parse_smtp_banner(banner: str) -> Dict:
        """Parse SMTP banner"""
        result = {'software': '', 'hostname': ''}
        
        # 220 mail.example.com ESMTP Postfix
        match = re.match(r'220\s+([^\s]+)\s+(?:E?SMTP)\s*(.*)', banner)
        if match:
            result['hostname'] = match.group(1)
            result['software'] = match.group(2).strip()
        
        return result
