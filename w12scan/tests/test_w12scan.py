"""
Tests for W12Scan components
"""
import pytest
import json
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime


class TestSearchService:
    """Tests for CyberspaceSearchService"""
    
    def test_parse_fofa_query_ip(self):
        """Test parsing IP query"""
        from w12scan.search.search_service import CyberspaceSearchService
        
        # Mock Elasticsearch
        with patch('w12scan.search.search_service.Elasticsearch'):
            service = CyberspaceSearchService(["http://localhost:9200"])
            
            result = service.parse_fofa_query('ip="1.1.1.1"')
            
            assert "query" in result
            assert "bool" in result["query"]
            assert {"term": {"ip": "1.1.1.1"}} in result["query"]["bool"]["must"]
    
    def test_parse_fofa_query_port(self):
        """Test parsing port query"""
        from w12scan.search.search_service import CyberspaceSearchService
        
        with patch('w12scan.search.search_service.Elasticsearch'):
            service = CyberspaceSearchService(["http://localhost:9200"])
            
            result = service.parse_fofa_query('port="80"')
            
            assert {"term": {"port": 80}} in result["query"]["bool"]["must"]
    
    def test_parse_fofa_query_title(self):
        """Test parsing title query"""
        from w12scan.search.search_service import CyberspaceSearchService
        
        with patch('w12scan.search.search_service.Elasticsearch'):
            service = CyberspaceSearchService(["http://localhost:9200"])
            
            result = service.parse_fofa_query('title="admin"')
            
            assert {"match": {"title": "admin"}} in result["query"]["bool"]["must"]
    
    def test_parse_fofa_query_combined(self):
        """Test parsing combined query"""
        from w12scan.search.search_service import CyberspaceSearchService
        
        with patch('w12scan.search.search_service.Elasticsearch'):
            service = CyberspaceSearchService(["http://localhost:9200"])
            
            result = service.parse_fofa_query('country="CN" && port="443"')
            
            must_clauses = result["query"]["bool"]["must"]
            assert {"term": {"country": "CN"}} in must_clauses
            assert {"term": {"port": 443}} in must_clauses


class TestFingerprintMatcher:
    """Tests for FingerprintMatcher"""
    
    def test_match_nginx(self):
        """Test matching Nginx fingerprint"""
        from w12scan.fingerprint.matcher import FingerprintMatcher
        
        matcher = FingerprintMatcher()
        
        results = matcher.match(
            header="Server: nginx/1.18.0\r\nContent-Type: text/html",
            banner="nginx"
        )
        
        assert len(results) > 0
        nginx_result = next((r for r in results if r['name'] == 'Nginx'), None)
        assert nginx_result is not None
        assert nginx_result['category'] == 'Web Server'
    
    def test_match_wordpress(self):
        """Test matching WordPress fingerprint"""
        from w12scan.fingerprint.matcher import FingerprintMatcher
        
        matcher = FingerprintMatcher()
        
        results = matcher.match(
            body='<link rel="stylesheet" href="/wp-content/themes/default/style.css">'
        )
        
        assert len(results) > 0
        wp_result = next((r for r in results if r['name'] == 'WordPress'), None)
        assert wp_result is not None
        assert wp_result['category'] == 'CMS'
    
    def test_match_with_version(self):
        """Test version extraction"""
        from w12scan.fingerprint.matcher import FingerprintMatcher
        
        matcher = FingerprintMatcher()
        
        results = matcher.match(
            banner="SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1"
        )
        
        ssh_result = next((r for r in results if r['name'] == 'OpenSSH'), None)
        assert ssh_result is not None
        assert ssh_result['version'] == '8.2'
    
    def test_no_match(self):
        """Test no fingerprint matched"""
        from w12scan.fingerprint.matcher import FingerprintMatcher
        
        matcher = FingerprintMatcher()
        
        results = matcher.match(
            banner="Unknown Service v1.0",
            header="X-Custom-Header: value"
        )
        
        # May match based on patterns, but specific apps shouldn't match
        for r in results:
            assert r['confidence'] < 100 or r['name'] not in ['Nginx', 'Apache']


class TestHelpers:
    """Tests for utility functions"""
    
    def test_validate_ip(self):
        """Test IP validation"""
        from w12scan.utils.helpers import validate_ip
        
        assert validate_ip("1.1.1.1") is True
        assert validate_ip("192.168.1.1") is True
        assert validate_ip("::1") is True
        assert validate_ip("invalid") is False
        assert validate_ip("256.1.1.1") is False
    
    def test_validate_cidr(self):
        """Test CIDR validation"""
        from w12scan.utils.helpers import validate_cidr
        
        assert validate_cidr("192.168.1.0/24") is True
        assert validate_cidr("10.0.0.0/8") is True
        assert validate_cidr("invalid") is False
    
    def test_parse_port_range(self):
        """Test port range parsing"""
        from w12scan.utils.helpers import parse_port_range
        
        assert parse_port_range("80") == [80]
        assert parse_port_range("80,443") == [80, 443]
        assert parse_port_range("80-82") == [80, 81, 82]
        assert parse_port_range("80,443,8000-8002") == [80, 443, 8000, 8001, 8002]
    
    def test_is_private_ip(self):
        """Test private IP detection"""
        from w12scan.utils.helpers import is_private_ip
        
        assert is_private_ip("192.168.1.1") is True
        assert is_private_ip("10.0.0.1") is True
        assert is_private_ip("172.16.0.1") is True
        assert is_private_ip("8.8.8.8") is False
        assert is_private_ip("1.1.1.1") is False
    
    def test_extract_title(self):
        """Test HTML title extraction"""
        from w12scan.utils.helpers import extract_title
        
        html = "<html><head><title>Test Page</title></head><body></body></html>"
        assert extract_title(html) == "Test Page"
        
        html_no_title = "<html><body>No title</body></html>"
        assert extract_title(html_no_title) == ""
    
    def test_extract_domain(self):
        """Test domain extraction from URL"""
        from w12scan.utils.helpers import extract_domain
        
        assert extract_domain("https://example.com/path") == "example.com"
        assert extract_domain("http://sub.example.com:8080/") == "sub.example.com"
        assert extract_domain("example.com") == "example.com"
    
    def test_chunk_list(self):
        """Test list chunking"""
        from w12scan.utils.helpers import chunk_list
        
        result = chunk_list([1, 2, 3, 4, 5], 2)
        assert result == [[1, 2], [3, 4], [5]]


class TestScanResult:
    """Tests for ScanResult dataclass"""
    
    def test_scan_result_creation(self):
        """Test ScanResult creation"""
        from w12scan.scanner.distributed_scanner import ScanResult
        
        result = ScanResult(
            ip="1.1.1.1",
            port=80,
            protocol="tcp",
            service="http"
        )
        
        assert result.ip == "1.1.1.1"
        assert result.port == 80
        assert result.protocol == "tcp"
        assert result.service == "http"
        assert result.timestamp != ""
    
    def test_scan_result_to_dict(self):
        """Test ScanResult serialization"""
        from w12scan.scanner.distributed_scanner import ScanResult
        
        result = ScanResult(
            ip="1.1.1.1",
            port=443,
            protocol="tcp",
            service="https"
        )
        
        data = result.to_dict()
        
        assert isinstance(data, dict)
        assert data["ip"] == "1.1.1.1"
        assert data["port"] == 443


class TestGeoIPService:
    """Tests for GeoIP service"""
    
    def test_geoip_result(self):
        """Test GeoIPResult creation"""
        from w12scan.services.geoip import GeoIPResult
        
        result = GeoIPResult(
            country="US",
            country_name="United States",
            city="Los Angeles"
        )
        
        data = result.to_dict()
        
        assert data["country"] == "US"
        assert data["country_name"] == "United States"
        assert data["city"] == "Los Angeles"


class TestConfiguration:
    """Tests for configuration module"""
    
    def test_config_from_env(self):
        """Test loading config from environment"""
        import os
        from w12scan.config.settings import W12ScanConfig
        
        # Set test environment variables
        os.environ["ES_HOSTS"] = "http://test:9200"
        os.environ["REDIS_URL"] = "redis://test:6379/0"
        
        config = W12ScanConfig.from_env()
        
        assert "http://test:9200" in config.elasticsearch.hosts
        assert config.redis.url == "redis://test:6379/0"
        
        # Cleanup
        del os.environ["ES_HOSTS"]
        del os.environ["REDIS_URL"]
    
    def test_api_config_defaults(self):
        """Test API config defaults"""
        from w12scan.config.settings import APIConfig
        
        config = APIConfig()
        
        assert config.host == "0.0.0.0"
        assert config.port == 8000
        assert config.debug is False


class TestAPIGateway:
    """Tests for API Gateway"""
    
    def test_health_check(self):
        """Test health check endpoint"""
        from w12scan.api.gateway import create_app
        
        with patch('w12scan.api.gateway.CyberspaceSearchService'):
            with patch('w12scan.api.gateway.DistributedScanner'):
                app = create_app({'TESTING': True})
                client = app.test_client()
                
                response = client.get('/health')
                
                assert response.status_code == 200
                data = json.loads(response.data)
                assert data['status'] == 'healthy'
    
    def test_login_success(self):
        """Test successful login"""
        from w12scan.api.gateway import create_app
        
        with patch('w12scan.api.gateway.CyberspaceSearchService'):
            with patch('w12scan.api.gateway.DistributedScanner'):
                app = create_app({'TESTING': True})
                client = app.test_client()
                
                response = client.post('/api/v1/auth/login',
                    data=json.dumps({'username': 'admin', 'password': 'admin'}),
                    content_type='application/json'
                )
                
                assert response.status_code == 200
                data = json.loads(response.data)
                assert 'token' in data
    
    def test_login_failure(self):
        """Test failed login"""
        from w12scan.api.gateway import create_app
        
        with patch('w12scan.api.gateway.CyberspaceSearchService'):
            with patch('w12scan.api.gateway.DistributedScanner'):
                app = create_app({'TESTING': True})
                client = app.test_client()
                
                response = client.post('/api/v1/auth/login',
                    data=json.dumps({'username': 'admin', 'password': 'wrong'}),
                    content_type='application/json'
                )
                
                assert response.status_code == 401
    
    def test_search_requires_auth(self):
        """Test search endpoint requires authentication"""
        from w12scan.api.gateway import create_app
        
        with patch('w12scan.api.gateway.CyberspaceSearchService'):
            with patch('w12scan.api.gateway.DistributedScanner'):
                app = create_app({'TESTING': True})
                client = app.test_client()
                
                response = client.get('/api/v1/search?q=port="80"')
                
                assert response.status_code == 401


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
