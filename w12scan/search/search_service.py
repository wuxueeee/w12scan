"""
Cyberspace Search Service for W12Scan
High-performance search engine with FOFA-style query syntax support
"""
from elasticsearch import Elasticsearch, helpers
from typing import List, Dict, Optional, Any, Tuple
from dataclasses import dataclass
from datetime import datetime
import re
import json
import logging

logger = logging.getLogger(__name__)


@dataclass
class SearchQuery:
    """Search query parameters"""
    query: str
    page: int = 1
    size: int = 20
    sort_field: str = "timestamp"
    sort_order: str = "desc"
    fields: List[str] = None
    
    def __post_init__(self):
        if self.fields is None:
            self.fields = ["ip", "port", "protocol", "service", "product", 
                          "title", "country", "city", "timestamp"]


class CyberspaceSearchService:
    """Cyberspace asset search service with FOFA-style query syntax"""
    
    INDEX_NAME = "cyberspace_assets"
    INDEX_ALIAS = "assets"
    
    def __init__(self, es_hosts: List[str], username: str = None, password: str = None):
        auth = (username, password) if username and password else None
        self.es = Elasticsearch(es_hosts, http_auth=auth)
        self._ensure_index()
    
    def _ensure_index(self):
        """Ensure index exists with proper mapping"""
        if not self.es.indices.exists(index=self.INDEX_NAME):
            self.create_index_mapping()
    
    def create_index_mapping(self):
        """Create index with optimized mapping for cyberspace assets"""
        mapping = {
            "mappings": {
                "properties": {
                    # Network info
                    "ip": {"type": "ip"},
                    "port": {"type": "integer"},
                    "protocol": {"type": "keyword"},
                    "transport": {"type": "keyword"},
                    
                    # Service info
                    "service": {"type": "keyword"},
                    "product": {
                        "type": "text",
                        "fields": {"keyword": {"type": "keyword"}}
                    },
                    "version": {"type": "keyword"},
                    "banner": {
                        "type": "text",
                        "analyzer": "standard"
                    },
                    
                    # HTTP info
                    "title": {
                        "type": "text",
                        "analyzer": "ik_max_word",
                        "fields": {"keyword": {"type": "keyword"}}
                    },
                    "header": {"type": "text"},
                    "body": {
                        "type": "text",
                        "index_options": "positions"
                    },
                    "server": {"type": "keyword"},
                    "status_code": {"type": "integer"},
                    "content_type": {"type": "keyword"},
                    "content_length": {"type": "integer"},
                    
                    # SSL Certificate
                    "cert": {
                        "type": "nested",
                        "properties": {
                            "subject": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                            "subject_cn": {"type": "keyword"},
                            "issuer": {"type": "text"},
                            "issuer_cn": {"type": "keyword"},
                            "serial": {"type": "keyword"},
                            "fingerprint": {"type": "keyword"},
                            "not_before": {"type": "date"},
                            "not_after": {"type": "date"},
                            "san": {"type": "keyword"}
                        }
                    },
                    
                    # Geographic info
                    "country": {"type": "keyword"},
                    "country_name": {"type": "keyword"},
                    "region": {"type": "keyword"},
                    "city": {"type": "keyword"},
                    "location": {"type": "geo_point"},
                    
                    # Network organization
                    "asn": {"type": "keyword"},
                    "org": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                    "isp": {"type": "keyword"},
                    
                    # Domain info
                    "domain": {"type": "keyword"},
                    "subdomain": {"type": "keyword"},
                    "host": {"type": "keyword"},
                    
                    # Device/OS info
                    "os": {"type": "keyword"},
                    "device": {"type": "keyword"},
                    "device_type": {"type": "keyword"},
                    
                    # Fingerprint and tags
                    "fingerprint": {"type": "keyword"},
                    "tags": {"type": "keyword"},
                    "cpe": {"type": "keyword"},
                    "honeypot": {"type": "boolean"},
                    
                    # Vulnerability info
                    "vulns": {
                        "type": "nested",
                        "properties": {
                            "cve": {"type": "keyword"},
                            "severity": {"type": "keyword"},
                            "cvss": {"type": "float"}
                        }
                    },
                    
                    # Metadata
                    "timestamp": {"type": "date"},
                    "update_time": {"type": "date"},
                    "scan_id": {"type": "keyword"}
                }
            },
            "settings": {
                "number_of_shards": 5,
                "number_of_replicas": 1,
                "refresh_interval": "30s",
                "index.mapping.total_fields.limit": 2000,
                "analysis": {
                    "analyzer": {
                        "ik_max_word": {
                            "type": "custom",
                            "tokenizer": "standard",
                            "filter": ["lowercase", "asciifolding"]
                        }
                    }
                }
            }
        }
        
        self.es.indices.create(index=self.INDEX_NAME, body=mapping, ignore=400)
        
        # Create alias
        self.es.indices.put_alias(index=self.INDEX_NAME, name=self.INDEX_ALIAS, ignore=400)
        
        logger.info(f"Index {self.INDEX_NAME} created successfully")
    
    def parse_fofa_query(self, query: str) -> Dict:
        """
        Parse FOFA-style query syntax to Elasticsearch DSL
        
        Supported syntax:
        - ip="1.1.1.1"
        - port="80"
        - title="admin"
        - body="password"
        - header="nginx"
        - domain="example.com"
        - host=".gov.cn"
        - server="Apache"
        - country="CN"
        - city="Beijing"
        - cert="Let's Encrypt"
        - protocol="https"
        - os="Windows"
        - banner="SSH"
        - asn="AS12345"
        - org="Alibaba"
        - app="WordPress"
        - is_honeypot=true
        - after="2023-01-01"
        - before="2023-12-31"
        
        Operators:
        - && (AND)
        - || (OR)
        - ! (NOT)
        - () (grouping)
        """
        dsl = {"bool": {"must": [], "should": [], "must_not": [], "filter": []}}
        
        # Field patterns and their ES query types
        field_patterns = {
            # Exact match fields (term query)
            r'ip="([^"]+)"': ("ip", "term"),
            r'port="(\d+)"': ("port", "term", int),
            r'protocol="([^"]+)"': ("protocol", "term"),
            r'service="([^"]+)"': ("service", "term"),
            r'country="([^"]+)"': ("country", "term"),
            r'city="([^"]+)"': ("city", "term"),
            r'asn="([^"]+)"': ("asn", "term"),
            r'status_code="(\d+)"': ("status_code", "term", int),
            r'device_type="([^"]+)"': ("device_type", "term"),
            
            # Full-text match fields
            r'title="([^"]+)"': ("title", "match"),
            r'body="([^"]+)"': ("body", "match"),
            r'header="([^"]+)"': ("header", "match"),
            r'banner="([^"]+)"': ("banner", "match"),
            r'server="([^"]+)"': ("server", "match"),
            r'product="([^"]+)"': ("product", "match"),
            r'os="([^"]+)"': ("os", "match"),
            r'org="([^"]+)"': ("org", "match"),
            
            # Wildcard match fields
            r'domain="([^"]+)"': ("domain", "wildcard"),
            r'host="([^"]+)"': ("host", "wildcard"),
            r'subdomain="([^"]+)"': ("subdomain", "wildcard"),
            
            # Nested fields (certificate)
            r'cert="([^"]+)"': ("cert.subject", "nested_match"),
            r'cert\.subject="([^"]+)"': ("cert.subject", "nested_match"),
            r'cert\.issuer="([^"]+)"': ("cert.issuer", "nested_match"),
            
            # Special fields
            r'app="([^"]+)"': ("fingerprint", "term"),
            r'tag="([^"]+)"': ("tags", "term"),
            r'cpe="([^"]+)"': ("cpe", "prefix"),
            r'is_honeypot=(true|false)': ("honeypot", "bool"),
        }
        
        # Date range patterns
        date_patterns = {
            r'after="([^"]+)"': ("timestamp", "gte"),
            r'before="([^"]+)"': ("timestamp", "lte"),
        }
        
        # IP range pattern
        ip_range_patterns = {
            r'ip="(\d+\.\d+\.\d+\.\d+/\d+)"': ("ip", "cidr"),
        }
        
        # Process standard field patterns
        for pattern, config in field_patterns.items():
            field = config[0]
            query_type = config[1]
            type_converter = config[2] if len(config) > 2 else str
            
            for match in re.finditer(pattern, query):
                value = match.group(1)
                
                # Check for NOT operator
                is_negated = query[max(0, match.start()-1):match.start()].strip().endswith('!')
                target_list = dsl["bool"]["must_not"] if is_negated else dsl["bool"]["must"]
                
                if query_type == "term":
                    target_list.append({"term": {field: type_converter(value)}})
                elif query_type == "match":
                    target_list.append({"match": {field: value}})
                elif query_type == "wildcard":
                    if not value.startswith('*') and not value.endswith('*'):
                        value = f"*{value}*"
                    target_list.append({"wildcard": {field: value}})
                elif query_type == "nested_match":
                    target_list.append({
                        "nested": {
                            "path": "cert",
                            "query": {"match": {field: value}}
                        }
                    })
                elif query_type == "bool":
                    target_list.append({"term": {field: value.lower() == 'true'}})
                elif query_type == "prefix":
                    target_list.append({"prefix": {field: value}})
        
        # Process date range patterns
        date_range = {}
        for pattern, (field, operator) in date_patterns.items():
            for match in re.finditer(pattern, query):
                value = match.group(1)
                if field not in date_range:
                    date_range[field] = {}
                date_range[field][operator] = value
        
        for field, range_values in date_range.items():
            dsl["bool"]["filter"].append({"range": {field: range_values}})
        
        # Process IP CIDR patterns
        for pattern, (field, query_type) in ip_range_patterns.items():
            for match in re.finditer(pattern, query):
                value = match.group(1)
                dsl["bool"]["filter"].append({"term": {field: value}})
        
        # Handle OR conditions
        or_parts = re.split(r'\s*\|\|\s*', query)
        if len(or_parts) > 1:
            should_clauses = []
            for part in or_parts:
                part_dsl = self.parse_fofa_query(part.strip())
                if part_dsl.get("query", {}).get("bool", {}).get("must"):
                    should_clauses.append({"bool": {"must": part_dsl["query"]["bool"]["must"]}})
            if should_clauses:
                return {"query": {"bool": {"should": should_clauses, "minimum_should_match": 1}}}
        
        return {"query": dsl}
    
    def search(self, query: SearchQuery) -> Dict:
        """Execute search query"""
        dsl = self.parse_fofa_query(query.query)
        
        # Pagination
        dsl["from"] = (query.page - 1) * query.size
        dsl["size"] = query.size
        
        # Sorting
        dsl["sort"] = [{query.sort_field: {"order": query.sort_order}}]
        
        # Source fields
        if query.fields:
            dsl["_source"] = query.fields
        
        # Aggregations for statistics
        dsl["aggs"] = {
            "countries": {
                "terms": {"field": "country", "size": 20}
            },
            "ports": {
                "terms": {"field": "port", "size": 30}
            },
            "services": {
                "terms": {"field": "service", "size": 20}
            },
            "products": {
                "terms": {"field": "product.keyword", "size": 20}
            },
            "asns": {
                "terms": {"field": "asn", "size": 10}
            },
            "os_distribution": {
                "terms": {"field": "os", "size": 10}
            }
        }
        
        # Highlighting
        dsl["highlight"] = {
            "fields": {
                "title": {},
                "banner": {},
                "body": {"fragment_size": 200, "number_of_fragments": 1}
            }
        }
        
        try:
            result = self.es.search(index=self.INDEX_NAME, body=dsl)
            return self._format_search_result(result, query)
        except Exception as e:
            logger.error(f"Search error: {e}")
            return {"error": str(e), "total": 0, "results": []}
    
    def _format_search_result(self, es_result: Dict, query: SearchQuery) -> Dict:
        """Format Elasticsearch result to standard response"""
        total = es_result["hits"]["total"]
        if isinstance(total, dict):
            total = total["value"]
        
        results = []
        for hit in es_result["hits"]["hits"]:
            doc = hit["_source"]
            doc["_id"] = hit["_id"]
            doc["_score"] = hit.get("_score")
            if "highlight" in hit:
                doc["_highlight"] = hit["highlight"]
            results.append(doc)
        
        # Format aggregations
        aggs = {}
        if "aggregations" in es_result:
            for agg_name, agg_data in es_result["aggregations"].items():
                aggs[agg_name] = [
                    {"key": bucket["key"], "count": bucket["doc_count"]}
                    for bucket in agg_data.get("buckets", [])
                ]
        
        return {
            "query": query.query,
            "total": total,
            "page": query.page,
            "size": query.size,
            "pages": (total + query.size - 1) // query.size,
            "results": results,
            "aggregations": aggs,
            "took_ms": es_result.get("took", 0)
        }
    
    def index_asset(self, asset: Dict) -> str:
        """Index a single asset"""
        asset["timestamp"] = asset.get("timestamp", datetime.utcnow().isoformat())
        doc_id = f"{asset['ip']}:{asset['port']}"
        
        result = self.es.index(
            index=self.INDEX_NAME,
            id=doc_id,
            body=asset,
            refresh=False
        )
        return result["_id"]
    
    def bulk_index_assets(self, assets: List[Dict]) -> Tuple[int, int]:
        """Bulk index assets"""
        actions = []
        for asset in assets:
            asset["timestamp"] = asset.get("timestamp", datetime.utcnow().isoformat())
            doc_id = f"{asset['ip']}:{asset['port']}"
            
            actions.append({
                "_index": self.INDEX_NAME,
                "_id": doc_id,
                "_source": asset
            })
        
        success, failed = helpers.bulk(
            self.es,
            actions,
            stats_only=True,
            raise_on_error=False
        )
        
        return success, failed
    
    def delete_asset(self, ip: str, port: int) -> bool:
        """Delete an asset"""
        doc_id = f"{ip}:{port}"
        try:
            self.es.delete(index=self.INDEX_NAME, id=doc_id)
            return True
        except Exception:
            return False
    
    def get_asset(self, ip: str, port: int) -> Optional[Dict]:
        """Get a specific asset"""
        doc_id = f"{ip}:{port}"
        try:
            result = self.es.get(index=self.INDEX_NAME, id=doc_id)
            return result["_source"]
        except Exception:
            return None
    
    def get_ip_assets(self, ip: str) -> List[Dict]:
        """Get all assets for an IP"""
        dsl = {
            "query": {"term": {"ip": ip}},
            "size": 1000,
            "sort": [{"port": {"order": "asc"}}]
        }
        
        result = self.es.search(index=self.INDEX_NAME, body=dsl)
        return [hit["_source"] for hit in result["hits"]["hits"]]
    
    def get_statistics(self) -> Dict:
        """Get overall statistics"""
        dsl = {
            "size": 0,
            "aggs": {
                "total_ips": {"cardinality": {"field": "ip"}},
                "total_domains": {"cardinality": {"field": "domain"}},
                "countries": {"terms": {"field": "country", "size": 250}},
                "top_ports": {"terms": {"field": "port", "size": 100}},
                "top_services": {"terms": {"field": "service", "size": 50}},
                "top_products": {"terms": {"field": "product.keyword", "size": 50}},
                "timeline": {
                    "date_histogram": {
                        "field": "timestamp",
                        "calendar_interval": "day"
                    }
                }
            }
        }
        
        result = self.es.search(index=self.INDEX_NAME, body=dsl)
        aggs = result["aggregations"]
        
        return {
            "total_assets": result["hits"]["total"]["value"] if isinstance(result["hits"]["total"], dict) else result["hits"]["total"],
            "total_ips": aggs["total_ips"]["value"],
            "total_domains": aggs["total_domains"]["value"],
            "countries": len(aggs["countries"]["buckets"]),
            "country_distribution": aggs["countries"]["buckets"][:20],
            "top_ports": aggs["top_ports"]["buckets"],
            "top_services": aggs["top_services"]["buckets"],
            "top_products": aggs["top_products"]["buckets"],
            "timeline": aggs["timeline"]["buckets"][-30:]
        }
    
    def refresh_index(self):
        """Refresh index for immediate search availability"""
        self.es.indices.refresh(index=self.INDEX_NAME)
    
    def get_similar_assets(self, ip: str, port: int, size: int = 10) -> List[Dict]:
        """Find similar assets based on fingerprint and service"""
        asset = self.get_asset(ip, port)
        if not asset:
            return []
        
        should_clauses = []
        if asset.get("fingerprint"):
            should_clauses.append({"term": {"fingerprint": asset["fingerprint"]}})
        if asset.get("product"):
            should_clauses.append({"match": {"product": asset["product"]}})
        if asset.get("service"):
            should_clauses.append({"term": {"service": asset["service"]}})
        if asset.get("title"):
            should_clauses.append({"match": {"title": asset["title"]}})
        
        if not should_clauses:
            return []
        
        dsl = {
            "query": {
                "bool": {
                    "should": should_clauses,
                    "must_not": [{"term": {"ip": ip}}],
                    "minimum_should_match": 1
                }
            },
            "size": size
        }
        
        result = self.es.search(index=self.INDEX_NAME, body=dsl)
        return [hit["_source"] for hit in result["hits"]["hits"]]
