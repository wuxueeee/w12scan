"""
GeoIP Service for W12Scan
Provides IP geolocation and ASN lookup
"""
from typing import Dict, Optional, Tuple
from dataclasses import dataclass
import logging
import os

logger = logging.getLogger(__name__)


@dataclass
class GeoIPResult:
    """GeoIP lookup result"""
    country: str = ""
    country_name: str = ""
    region: str = ""
    city: str = ""
    latitude: float = 0.0
    longitude: float = 0.0
    timezone: str = ""
    asn: str = ""
    org: str = ""
    isp: str = ""
    
    def to_dict(self) -> Dict:
        return {
            "country": self.country,
            "country_name": self.country_name,
            "region": self.region,
            "city": self.city,
            "location": {
                "lat": self.latitude,
                "lon": self.longitude
            } if self.latitude and self.longitude else None,
            "timezone": self.timezone,
            "asn": self.asn,
            "org": self.org,
            "isp": self.isp
        }


class GeoIPService:
    """GeoIP lookup service using MaxMind databases"""
    
    def __init__(self, city_db_path: str = None, asn_db_path: str = None):
        self.city_reader = None
        self.asn_reader = None
        self._initialized = False
        
        city_path = city_db_path or os.environ.get(
            'GEOIP_DB_PATH', '/var/lib/GeoIP/GeoLite2-City.mmdb'
        )
        asn_path = asn_db_path or os.environ.get(
            'GEOIP_ASN_DB_PATH', '/var/lib/GeoIP/GeoLite2-ASN.mmdb'
        )
        
        self._init_readers(city_path, asn_path)
    
    def _init_readers(self, city_path: str, asn_path: str):
        """Initialize MaxMind database readers"""
        try:
            import geoip2.database
            
            if os.path.exists(city_path):
                self.city_reader = geoip2.database.Reader(city_path)
                logger.info(f"Loaded GeoIP City database: {city_path}")
            else:
                logger.warning(f"GeoIP City database not found: {city_path}")
            
            if os.path.exists(asn_path):
                self.asn_reader = geoip2.database.Reader(asn_path)
                logger.info(f"Loaded GeoIP ASN database: {asn_path}")
            else:
                logger.warning(f"GeoIP ASN database not found: {asn_path}")
            
            self._initialized = self.city_reader is not None
            
        except ImportError:
            logger.warning("geoip2 not installed, using fallback IP lookup")
        except Exception as e:
            logger.error(f"Failed to initialize GeoIP: {e}")
    
    def lookup(self, ip: str) -> GeoIPResult:
        """Lookup IP address geolocation and ASN"""
        result = GeoIPResult()
        
        if not self._initialized:
            return self._fallback_lookup(ip)
        
        try:
            # City lookup
            if self.city_reader:
                city_response = self.city_reader.city(ip)
                result.country = city_response.country.iso_code or ""
                result.country_name = city_response.country.name or ""
                result.region = city_response.subdivisions.most_specific.name or "" if city_response.subdivisions else ""
                result.city = city_response.city.name or ""
                result.latitude = city_response.location.latitude or 0.0
                result.longitude = city_response.location.longitude or 0.0
                result.timezone = city_response.location.time_zone or ""
            
            # ASN lookup
            if self.asn_reader:
                asn_response = self.asn_reader.asn(ip)
                result.asn = f"AS{asn_response.autonomous_system_number}" if asn_response.autonomous_system_number else ""
                result.org = asn_response.autonomous_system_organization or ""
                result.isp = result.org  # ASN org is typically the ISP
                
        except Exception as e:
            logger.debug(f"GeoIP lookup failed for {ip}: {e}")
            return self._fallback_lookup(ip)
        
        return result
    
    def _fallback_lookup(self, ip: str) -> GeoIPResult:
        """Fallback IP lookup using online API"""
        result = GeoIPResult()
        
        try:
            import urllib.request
            import json
            
            # Use ip-api.com as fallback (free tier: 45 requests/minute)
            url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,region,regionName,city,lat,lon,timezone,isp,org,as"
            
            with urllib.request.urlopen(url, timeout=5) as response:
                data = json.loads(response.read().decode())
                
                if data.get('status') == 'success':
                    result.country = data.get('countryCode', '')
                    result.country_name = data.get('country', '')
                    result.region = data.get('regionName', '')
                    result.city = data.get('city', '')
                    result.latitude = data.get('lat', 0.0)
                    result.longitude = data.get('lon', 0.0)
                    result.timezone = data.get('timezone', '')
                    result.isp = data.get('isp', '')
                    result.org = data.get('org', '')
                    
                    # Parse ASN from 'as' field (e.g., "AS12345 Example Inc")
                    as_field = data.get('as', '')
                    if as_field:
                        parts = as_field.split(' ', 1)
                        result.asn = parts[0] if parts else ''
                        
        except Exception as e:
            logger.debug(f"Fallback GeoIP lookup failed for {ip}: {e}")
        
        return result
    
    def batch_lookup(self, ips: list) -> Dict[str, GeoIPResult]:
        """Batch lookup multiple IPs"""
        results = {}
        for ip in ips:
            results[ip] = self.lookup(ip)
        return results
    
    def close(self):
        """Close database readers"""
        if self.city_reader:
            self.city_reader.close()
        if self.asn_reader:
            self.asn_reader.close()
    
    def __enter__(self):
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()


# Global instance
_geoip_service: Optional[GeoIPService] = None


def get_geoip_service() -> GeoIPService:
    """Get global GeoIP service instance"""
    global _geoip_service
    if _geoip_service is None:
        _geoip_service = GeoIPService()
    return _geoip_service


def enrich_asset_with_geo(asset: Dict) -> Dict:
    """Enrich asset data with geolocation information"""
    ip = asset.get('ip')
    if not ip:
        return asset
    
    geo = get_geoip_service().lookup(ip)
    geo_dict = geo.to_dict()
    
    # Merge geo data into asset
    for key, value in geo_dict.items():
        if value and key not in asset:
            asset[key] = value
    
    return asset
