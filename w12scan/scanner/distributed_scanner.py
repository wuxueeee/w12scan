"""
Distributed Scanner Engine for W12Scan Cyberspace Search Engine
Supports high-performance port scanning, service detection, and fingerprint identification
"""
from celery import Celery, group, chain, chord
from typing import List, Dict, Optional, Any
from dataclasses import dataclass, asdict
from datetime import datetime
import json
import logging
import socket
import struct
import ipaddress

logger = logging.getLogger(__name__)


@dataclass
class ScanResult:
    """Scan result data structure"""
    ip: str
    port: int
    protocol: str
    service: str = ""
    product: str = ""
    version: str = ""
    banner: str = ""
    status: str = "open"
    timestamp: str = ""
    
    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.utcnow().isoformat()
    
    def to_dict(self) -> Dict:
        return asdict(self)


class DistributedScanner:
    """Distributed scanning engine based on Celery"""
    
    def __init__(self, broker_url: str, backend_url: str = None):
        self.app = Celery(
            'w12scan_scanner',
            broker=broker_url,
            backend=backend_url or broker_url
        )
        self._configure_celery()
        self._register_tasks()
    
    def _configure_celery(self):
        """Configure Celery settings"""
        self.app.conf.update(
            task_serializer='json',
            accept_content=['json'],
            result_serializer='json',
            timezone='UTC',
            enable_utc=True,
            task_track_started=True,
            task_time_limit=300,
            task_soft_time_limit=240,
            worker_prefetch_multiplier=4,
            worker_concurrency=8,
            task_acks_late=True,
            task_reject_on_worker_lost=True,
            task_routes={
                'scanner.port_scan': {'queue': 'port_scan'},
                'scanner.service_detect': {'queue': 'service_detect'},
                'scanner.fingerprint_detect': {'queue': 'fingerprint'},
                'scanner.banner_grab': {'queue': 'banner'},
            }
        )
    
    def _register_tasks(self):
        """Register Celery tasks"""
        
        @self.app.task(bind=True, name='scanner.port_scan', max_retries=3)
        def port_scan_task(self, ip_range: str, ports: str, rate: int = 10000) -> List[Dict]:
            """Port scanning task using masscan"""
            try:
                import masscan
                scanner = masscan.PortScanner()
                scanner.scan(ip_range, ports=ports, arguments=f'--rate={rate}')
                
                results = []
                for ip, data in scanner.scan_result.get('scan', {}).items():
                    for proto, ports_data in data.items():
                        for port, info in ports_data.items():
                            results.append(ScanResult(
                                ip=ip,
                                port=int(port),
                                protocol=proto,
                                status=info.get('state', 'open')
                            ).to_dict())
                return results
            except ImportError:
                return port_scan_socket(ip_range, ports)
            except Exception as e:
                logger.error(f"Port scan error: {e}")
                self.retry(countdown=60, exc=e)
        
        @self.app.task(bind=True, name='scanner.service_detect', max_retries=2)
        def service_detect_task(self, ip: str, port: int) -> Dict:
            """Service detection using nmap"""
            try:
                import nmap
                nm = nmap.PortScanner()
                nm.scan(ip, str(port), arguments='-sV -sC --version-intensity 5')
                
                if ip in nm.all_hosts():
                    host_data = nm[ip]
                    for proto in ['tcp', 'udp']:
                        if proto in host_data and port in host_data[proto]:
                            port_data = host_data[proto][port]
                            return ScanResult(
                                ip=ip,
                                port=port,
                                protocol=proto,
                                service=port_data.get('name', ''),
                                product=port_data.get('product', ''),
                                version=port_data.get('version', ''),
                                banner=port_data.get('extrainfo', '')
                            ).to_dict()
                return {}
            except ImportError:
                return service_detect_simple(ip, port)
            except Exception as e:
                logger.error(f"Service detect error: {e}")
                self.retry(countdown=30, exc=e)
        
        @self.app.task(bind=True, name='scanner.banner_grab')
        def banner_grab_task(self, ip: str, port: int, timeout: int = 5) -> Dict:
            """Banner grabbing task"""
            banner = ""
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                sock.connect((ip, port))
                
                # Send probe based on common protocols
                probes = {
                    80: b"GET / HTTP/1.1\r\nHost: %s\r\n\r\n" % ip.encode(),
                    443: b"",
                    22: b"",
                    21: b"",
                    25: b"EHLO test\r\n",
                    110: b"",
                    143: b"",
                }
                
                probe = probes.get(port, b"\r\n")
                if probe:
                    sock.send(probe)
                
                banner = sock.recv(4096).decode('utf-8', errors='ignore')
                sock.close()
            except Exception as e:
                logger.debug(f"Banner grab failed for {ip}:{port} - {e}")
            
            return {
                "ip": ip,
                "port": port,
                "banner": banner,
                "timestamp": datetime.utcnow().isoformat()
            }
        
        @self.app.task(bind=True, name='scanner.fingerprint_detect')
        def fingerprint_detect_task(self, ip: str, port: int, banner: str, 
                                    header: str = "", body: str = "") -> Dict:
            """Fingerprint detection task"""
            from w12scan.fingerprint.matcher import FingerprintMatcher
            
            matcher = FingerprintMatcher()
            result = matcher.match(banner=banner, header=header, body=body, port=port)
            
            return {
                "ip": ip,
                "port": port,
                "fingerprints": result,
                "timestamp": datetime.utcnow().isoformat()
            }
        
        @self.app.task(name='scanner.http_probe')
        def http_probe_task(ip: str, port: int, use_https: bool = False) -> Dict:
            """HTTP/HTTPS probe task"""
            import urllib.request
            import ssl
            
            protocol = "https" if use_https else "http"
            url = f"{protocol}://{ip}:{port}/"
            
            result = {
                "ip": ip,
                "port": port,
                "protocol": protocol,
                "title": "",
                "header": "",
                "body": "",
                "status_code": 0,
                "server": "",
                "timestamp": datetime.utcnow().isoformat()
            }
            
            try:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                
                req = urllib.request.Request(url, headers={
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                })
                
                with urllib.request.urlopen(req, timeout=10, context=context) as response:
                    result["status_code"] = response.getcode()
                    result["header"] = str(response.headers)
                    result["server"] = response.headers.get('Server', '')
                    
                    body = response.read(100000).decode('utf-8', errors='ignore')
                    result["body"] = body
                    
                    # Extract title
                    import re
                    title_match = re.search(r'<title[^>]*>([^<]+)</title>', body, re.IGNORECASE)
                    if title_match:
                        result["title"] = title_match.group(1).strip()
            
            except Exception as e:
                logger.debug(f"HTTP probe failed for {url}: {e}")
            
            return result
        
        @self.app.task(name='scanner.ssl_cert_extract')
        def ssl_cert_extract_task(ip: str, port: int = 443) -> Dict:
            """Extract SSL certificate information"""
            import ssl
            
            result = {
                "ip": ip,
                "port": port,
                "cert": None,
                "timestamp": datetime.utcnow().isoformat()
            }
            
            try:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                
                with socket.create_connection((ip, port), timeout=10) as sock:
                    with context.wrap_socket(sock, server_hostname=ip) as ssock:
                        cert = ssock.getpeercert(binary_form=False)
                        if cert:
                            result["cert"] = {
                                "subject": dict(x[0] for x in cert.get('subject', [])),
                                "issuer": dict(x[0] for x in cert.get('issuer', [])),
                                "version": cert.get('version'),
                                "serial_number": cert.get('serialNumber'),
                                "not_before": cert.get('notBefore'),
                                "not_after": cert.get('notAfter'),
                                "san": cert.get('subjectAltName', [])
                            }
            except Exception as e:
                logger.debug(f"SSL cert extraction failed for {ip}:{port}: {e}")
            
            return result
        
        # Store task references
        self.port_scan = port_scan_task
        self.service_detect = service_detect_task
        self.banner_grab = banner_grab_task
        self.fingerprint_detect = fingerprint_detect_task
        self.http_probe = http_probe_task
        self.ssl_cert_extract = ssl_cert_extract_task
    
    def schedule_full_scan(self, targets: List[str], ports: str = "1-65535") -> str:
        """Schedule a full scan workflow"""
        # Create scan workflow
        workflow = chain(
            self.port_scan.s(targets[0] if len(targets) == 1 else ','.join(targets), ports),
            self._process_port_results.s()
        )
        
        result = workflow.apply_async()
        return result.id
    
    def schedule_quick_scan(self, targets: List[str], 
                           ports: str = "21,22,23,25,80,110,143,443,445,3306,3389,6379,8080,8443,9200") -> str:
        """Schedule a quick scan on common ports"""
        workflow = self.port_scan.apply_async(
            args=[','.join(targets), ports],
            queue='port_scan'
        )
        return workflow.id
    
    def schedule_service_scan(self, ip: str, port: int) -> str:
        """Schedule service detection for specific IP:port"""
        workflow = chain(
            self.banner_grab.s(ip, port),
            self.service_detect.s(ip, port),
            self.fingerprint_detect.s(ip, port)
        )
        result = workflow.apply_async()
        return result.id
    
    @property
    def _process_port_results(self):
        """Process port scan results and schedule service detection"""
        @self.app.task(name='scanner.process_results')
        def process_results(port_results: List[Dict]) -> List[str]:
            task_ids = []
            for result in port_results:
                ip = result.get('ip')
                port = result.get('port')
                if ip and port:
                    # Schedule service detection
                    task = self.service_detect.apply_async(args=[ip, port])
                    task_ids.append(task.id)
            return task_ids
        return process_results


def port_scan_socket(ip_range: str, ports: str) -> List[Dict]:
    """Fallback port scanning using socket (when masscan is not available)"""
    results = []
    
    # Parse ports
    port_list = []
    for part in ports.split(','):
        if '-' in part:
            start, end = map(int, part.split('-'))
            port_list.extend(range(start, min(end + 1, start + 1000)))
        else:
            port_list.append(int(part))
    
    # Parse IP range
    try:
        network = ipaddress.ip_network(ip_range, strict=False)
        ip_list = [str(ip) for ip in network.hosts()][:256]
    except ValueError:
        ip_list = [ip_range]
    
    for ip in ip_list:
        for port in port_list[:100]:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    results.append(ScanResult(
                        ip=ip,
                        port=port,
                        protocol='tcp',
                        status='open'
                    ).to_dict())
                sock.close()
            except Exception:
                pass
    
    return results


def service_detect_simple(ip: str, port: int) -> Dict:
    """Simple service detection without nmap"""
    common_services = {
        21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp',
        53: 'dns', 80: 'http', 110: 'pop3', 143: 'imap',
        443: 'https', 445: 'smb', 993: 'imaps', 995: 'pop3s',
        1433: 'mssql', 1521: 'oracle', 3306: 'mysql',
        3389: 'rdp', 5432: 'postgresql', 5900: 'vnc',
        6379: 'redis', 8080: 'http-proxy', 8443: 'https-alt',
        9200: 'elasticsearch', 27017: 'mongodb'
    }
    
    return ScanResult(
        ip=ip,
        port=port,
        protocol='tcp',
        service=common_services.get(port, 'unknown')
    ).to_dict()


class ScannerManager:
    """Scanner task management"""
    
    def __init__(self, scanner: DistributedScanner):
        self.scanner = scanner
        self.active_scans: Dict[str, Dict] = {}
    
    def create_scan_job(self, targets: List[str], scan_type: str = 'quick',
                        ports: str = None, callback_url: str = None) -> Dict:
        """Create a new scan job"""
        job_id = datetime.utcnow().strftime('%Y%m%d%H%M%S') + '_' + str(hash(tuple(targets)))[:8]
        
        if scan_type == 'full':
            task_id = self.scanner.schedule_full_scan(targets, ports or "1-65535")
        else:
            task_id = self.scanner.schedule_quick_scan(targets, ports)
        
        self.active_scans[job_id] = {
            'task_id': task_id,
            'targets': targets,
            'scan_type': scan_type,
            'status': 'running',
            'created_at': datetime.utcnow().isoformat(),
            'callback_url': callback_url
        }
        
        return {'job_id': job_id, 'task_id': task_id, 'status': 'running'}
    
    def get_scan_status(self, job_id: str) -> Dict:
        """Get scan job status"""
        if job_id not in self.active_scans:
            return {'error': 'Job not found'}
        
        job = self.active_scans[job_id]
        result = self.scanner.app.AsyncResult(job['task_id'])
        
        return {
            'job_id': job_id,
            'status': result.status,
            'result': result.result if result.ready() else None,
            'created_at': job['created_at']
        }
    
    def cancel_scan(self, job_id: str) -> bool:
        """Cancel a running scan"""
        if job_id not in self.active_scans:
            return False
        
        job = self.active_scans[job_id]
        self.scanner.app.control.revoke(job['task_id'], terminate=True)
        job['status'] = 'cancelled'
        return True
