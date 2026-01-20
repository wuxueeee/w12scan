"""
W12Scan API Gateway and REST Endpoints
Provides RESTful API for cyberspace search engine
"""
from flask import Flask, request, jsonify, g
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from functools import wraps
from typing import Dict, List, Optional
from datetime import datetime, timedelta
import jwt
import hashlib
import logging
import os
import redis

from w12scan.search.search_service import CyberspaceSearchService, SearchQuery
from w12scan.scanner.distributed_scanner import DistributedScanner, ScannerManager

logger = logging.getLogger(__name__)


def create_app(config: Dict = None) -> Flask:
    """Create and configure Flask application"""
    app = Flask(__name__)
    
    # Load configuration
    app.config.update({
        'SECRET_KEY': os.environ.get('SECRET_KEY', 'w12scan-secret-key-change-in-production'),
        'JWT_EXPIRATION_HOURS': 24,
        'ES_HOSTS': os.environ.get('ES_HOSTS', 'http://localhost:9200').split(','),
        'REDIS_URL': os.environ.get('REDIS_URL', 'redis://localhost:6379/0'),
        'CELERY_BROKER': os.environ.get('CELERY_BROKER', 'redis://localhost:6379/1'),
        'API_RATE_LIMIT': os.environ.get('API_RATE_LIMIT', '100/hour'),
        'MAX_SEARCH_SIZE': 10000,
        'DEFAULT_PAGE_SIZE': 20,
    })
    
    if config:
        app.config.update(config)
    
    # Enable CORS
    CORS(app, origins="*", supports_credentials=True)
    
    # Rate limiting
    limiter = Limiter(
        app=app,
        key_func=get_remote_address,
        default_limits=[app.config['API_RATE_LIMIT']],
        storage_uri=app.config['REDIS_URL']
    )
    
    # Initialize services
    search_service = CyberspaceSearchService(app.config['ES_HOSTS'])
    scanner = DistributedScanner(app.config['CELERY_BROKER'])
    scanner_manager = ScannerManager(scanner)
    
    # Store services in app context
    app.search_service = search_service
    app.scanner = scanner
    app.scanner_manager = scanner_manager
    
    # JWT Authentication decorator
    def require_auth(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            token = request.headers.get('Authorization', '').replace('Bearer ', '')
            if not token:
                api_key = request.headers.get('X-API-Key') or request.args.get('key')
                if api_key:
                    # Validate API key
                    user = validate_api_key(api_key)
                    if user:
                        g.user = user
                        return f(*args, **kwargs)
                return jsonify({'error': 'Authentication required'}), 401
            
            try:
                payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
                g.user = payload
            except jwt.ExpiredSignatureError:
                return jsonify({'error': 'Token expired'}), 401
            except jwt.InvalidTokenError:
                return jsonify({'error': 'Invalid token'}), 401
            
            return f(*args, **kwargs)
        return decorated
    
    def validate_api_key(api_key: str) -> Optional[Dict]:
        """Validate API key and return user info"""
        # In production, this should check against database
        # For demo, accept any key starting with 'w12scan_'
        if api_key and api_key.startswith('w12scan_'):
            return {'user_id': hashlib.md5(api_key.encode()).hexdigest()[:8], 'role': 'user'}
        return None
    
    # ==================== Health Check ====================
    @app.route('/health', methods=['GET'])
    def health_check():
        """Health check endpoint"""
        return jsonify({
            'status': 'healthy',
            'timestamp': datetime.utcnow().isoformat(),
            'version': '1.0.0'
        })
    
    # ==================== Authentication ====================
    @app.route('/api/v1/auth/login', methods=['POST'])
    def login():
        """User login and get JWT token"""
        data = request.get_json() or {}
        username = data.get('username')
        password = data.get('password')
        
        # In production, validate against database
        if not username or not password:
            return jsonify({'error': 'Username and password required'}), 400
        
        # Demo: accept admin/admin
        if username == 'admin' and password == 'admin':
            token = jwt.encode({
                'user_id': 'admin',
                'username': username,
                'role': 'admin',
                'exp': datetime.utcnow() + timedelta(hours=app.config['JWT_EXPIRATION_HOURS'])
            }, app.config['SECRET_KEY'], algorithm='HS256')
            
            return jsonify({
                'token': token,
                'expires_in': app.config['JWT_EXPIRATION_HOURS'] * 3600,
                'user': {'username': username, 'role': 'admin'}
            })
        
        return jsonify({'error': 'Invalid credentials'}), 401
    
    @app.route('/api/v1/auth/apikey', methods=['POST'])
    @require_auth
    def generate_api_key():
        """Generate API key for current user"""
        import secrets
        api_key = f"w12scan_{secrets.token_hex(16)}"
        
        # In production, store in database
        return jsonify({
            'api_key': api_key,
            'created_at': datetime.utcnow().isoformat()
        })
    
    # ==================== Search API ====================
    @app.route('/api/v1/search', methods=['GET', 'POST'])
    @require_auth
    @limiter.limit("200/hour")
    def search():
        """
        Search cyberspace assets
        
        Query parameters or JSON body:
        - q: FOFA-style query string
        - page: Page number (default: 1)
        - size: Results per page (default: 20, max: 100)
        - fields: Comma-separated list of fields to return
        """
        if request.method == 'POST':
            data = request.get_json() or {}
        else:
            data = request.args.to_dict()
        
        query_str = data.get('q') or data.get('query', '')
        if not query_str:
            return jsonify({'error': 'Query parameter "q" is required'}), 400
        
        page = min(max(int(data.get('page', 1)), 1), 1000)
        size = min(max(int(data.get('size', app.config['DEFAULT_PAGE_SIZE'])), 1), 100)
        
        fields = data.get('fields')
        if fields and isinstance(fields, str):
            fields = [f.strip() for f in fields.split(',')]
        
        query = SearchQuery(
            query=query_str,
            page=page,
            size=size,
            fields=fields
        )
        
        result = search_service.search(query)
        return jsonify(result)
    
    @app.route('/api/v1/search/stats', methods=['GET'])
    @require_auth
    def search_stats():
        """Get search statistics"""
        stats = search_service.get_statistics()
        return jsonify(stats)
    
    @app.route('/api/v1/search/export', methods=['POST'])
    @require_auth
    @limiter.limit("10/hour")
    def export_results():
        """Export search results (limited to 10000)"""
        data = request.get_json() or {}
        query_str = data.get('q', '')
        format_type = data.get('format', 'json')
        max_results = min(int(data.get('max', 1000)), app.config['MAX_SEARCH_SIZE'])
        
        if not query_str:
            return jsonify({'error': 'Query required'}), 400
        
        query = SearchQuery(query=query_str, page=1, size=max_results)
        result = search_service.search(query)
        
        if format_type == 'csv':
            import csv
            from io import StringIO
            
            output = StringIO()
            if result['results']:
                writer = csv.DictWriter(output, fieldnames=result['results'][0].keys())
                writer.writeheader()
                writer.writerows(result['results'])
            
            return output.getvalue(), 200, {
                'Content-Type': 'text/csv',
                'Content-Disposition': 'attachment; filename=export.csv'
            }
        
        return jsonify(result['results'])
    
    # ==================== Asset API ====================
    @app.route('/api/v1/asset/<ip>', methods=['GET'])
    @require_auth
    def get_ip_assets(ip: str):
        """Get all assets for an IP address"""
        assets = search_service.get_ip_assets(ip)
        return jsonify({
            'ip': ip,
            'total': len(assets),
            'assets': assets
        })
    
    @app.route('/api/v1/asset/<ip>/<int:port>', methods=['GET'])
    @require_auth
    def get_asset(ip: str, port: int):
        """Get specific asset by IP and port"""
        asset = search_service.get_asset(ip, port)
        if not asset:
            return jsonify({'error': 'Asset not found'}), 404
        return jsonify(asset)
    
    @app.route('/api/v1/asset/<ip>/<int:port>/similar', methods=['GET'])
    @require_auth
    def get_similar_assets(ip: str, port: int):
        """Get similar assets based on fingerprint"""
        size = min(int(request.args.get('size', 10)), 100)
        assets = search_service.get_similar_assets(ip, port, size)
        return jsonify({
            'total': len(assets),
            'assets': assets
        })
    
    # ==================== Scan API ====================
    @app.route('/api/v1/scan', methods=['POST'])
    @require_auth
    @limiter.limit("10/hour")
    def create_scan():
        """
        Create a new scan job
        
        JSON body:
        - targets: List of IP addresses or CIDR ranges
        - scan_type: 'quick' or 'full' (default: quick)
        - ports: Port specification (default: common ports)
        - callback_url: Optional webhook URL for results
        """
        data = request.get_json() or {}
        
        targets = data.get('targets', [])
        if not targets:
            return jsonify({'error': 'Targets required'}), 400
        
        if isinstance(targets, str):
            targets = [targets]
        
        # Validate targets
        import ipaddress
        validated_targets = []
        for target in targets[:100]:  # Limit to 100 targets
            try:
                ipaddress.ip_network(target, strict=False)
                validated_targets.append(target)
            except ValueError:
                pass
        
        if not validated_targets:
            return jsonify({'error': 'No valid targets provided'}), 400
        
        scan_type = data.get('scan_type', 'quick')
        ports = data.get('ports')
        callback_url = data.get('callback_url')
        
        result = scanner_manager.create_scan_job(
            targets=validated_targets,
            scan_type=scan_type,
            ports=ports,
            callback_url=callback_url
        )
        
        return jsonify(result), 202
    
    @app.route('/api/v1/scan/<job_id>', methods=['GET'])
    @require_auth
    def get_scan_status(job_id: str):
        """Get scan job status"""
        status = scanner_manager.get_scan_status(job_id)
        if 'error' in status:
            return jsonify(status), 404
        return jsonify(status)
    
    @app.route('/api/v1/scan/<job_id>', methods=['DELETE'])
    @require_auth
    def cancel_scan(job_id: str):
        """Cancel a running scan"""
        success = scanner_manager.cancel_scan(job_id)
        if success:
            return jsonify({'status': 'cancelled'})
        return jsonify({'error': 'Scan not found or already completed'}), 404
    
    # ==================== Statistics API ====================
    @app.route('/api/v1/stats/overview', methods=['GET'])
    @require_auth
    def stats_overview():
        """Get overview statistics"""
        stats = search_service.get_statistics()
        return jsonify({
            'total_assets': stats['total_assets'],
            'total_ips': stats['total_ips'],
            'total_domains': stats['total_domains'],
            'countries': stats['countries'],
            'updated_at': datetime.utcnow().isoformat()
        })
    
    @app.route('/api/v1/stats/ports', methods=['GET'])
    @require_auth
    def stats_ports():
        """Get port distribution statistics"""
        stats = search_service.get_statistics()
        return jsonify({
            'ports': stats['top_ports']
        })
    
    @app.route('/api/v1/stats/services', methods=['GET'])
    @require_auth
    def stats_services():
        """Get service distribution statistics"""
        stats = search_service.get_statistics()
        return jsonify({
            'services': stats['top_services'],
            'products': stats['top_products']
        })
    
    @app.route('/api/v1/stats/geo', methods=['GET'])
    @require_auth
    def stats_geo():
        """Get geographic distribution statistics"""
        stats = search_service.get_statistics()
        return jsonify({
            'countries': stats['country_distribution']
        })
    
    @app.route('/api/v1/stats/timeline', methods=['GET'])
    @require_auth
    def stats_timeline():
        """Get timeline statistics"""
        stats = search_service.get_statistics()
        return jsonify({
            'timeline': stats['timeline']
        })
    
    # ==================== Error Handlers ====================
    @app.errorhandler(400)
    def bad_request(e):
        return jsonify({'error': 'Bad request'}), 400
    
    @app.errorhandler(404)
    def not_found(e):
        return jsonify({'error': 'Not found'}), 404
    
    @app.errorhandler(429)
    def rate_limit_exceeded(e):
        return jsonify({'error': 'Rate limit exceeded'}), 429
    
    @app.errorhandler(500)
    def internal_error(e):
        logger.error(f"Internal error: {e}")
        return jsonify({'error': 'Internal server error'}), 500
    
    return app


# API Documentation
API_DOCS = """
# W12Scan Cyberspace Search Engine API

## Authentication

All API endpoints require authentication via JWT token or API key.

### Get JWT Token
```
POST /api/v1/auth/login
Content-Type: application/json

{"username": "admin", "password": "admin"}
```

### Use JWT Token
```
Authorization: Bearer <token>
```

### Use API Key
```
X-API-Key: w12scan_xxxxx
```
or
```
?key=w12scan_xxxxx
```

## Search API

### Search Assets
```
GET /api/v1/search?q=<query>&page=1&size=20

# FOFA-style query examples:
ip="1.1.1.1"
port="80"
title="admin"
domain="example.com"
country="CN" && port="443"
server="nginx" || server="apache"
```

### Get Asset Details
```
GET /api/v1/asset/<ip>/<port>
```

### Export Results
```
POST /api/v1/search/export
Content-Type: application/json

{"q": "country=\"CN\"", "format": "csv", "max": 1000}
```

## Scan API

### Create Scan Job
```
POST /api/v1/scan
Content-Type: application/json

{
    "targets": ["192.168.1.0/24"],
    "scan_type": "quick",
    "ports": "80,443,8080"
}
```

### Get Scan Status
```
GET /api/v1/scan/<job_id>
```

## Statistics API

### Get Overview
```
GET /api/v1/stats/overview
```

### Get Port Distribution
```
GET /api/v1/stats/ports
```

### Get Geographic Distribution
```
GET /api/v1/stats/geo
```
"""


def main():
    """Run the API server"""
    import os
    app = create_app()
    port = int(os.environ.get('WORKER_1', os.environ.get('PORT', 8000)))
    app.run(host='0.0.0.0', port=port, debug=os.environ.get('DEBUG', 'false').lower() == 'true')


if __name__ == '__main__':
    main()
