import requests
import time
from datetime import datetime


class VirusTotalService:
    """Service for querying the VirusTotal API v3."""

    BASE_URL = 'https://www.virustotal.com/api/v3'

    def __init__(self, api_key):
        self.api_key = api_key
        self.headers = {
            'x-apikey': self.api_key,
            'Accept': 'application/json'
        }

    def query_ip(self, ip_address):
        """Query VirusTotal for an IP address."""
        start_time = time.time()
        try:
            url = f'{self.BASE_URL}/ip_addresses/{ip_address}'
            response = requests.get(url, headers=self.headers, timeout=30)
            elapsed = time.time() - start_time

            if response.status_code == 200:
                data = response.json().get('data', {}).get('attributes', {})
                stats = data.get('last_analysis_stats', {})
                return {
                    'success': True,
                    'malicious': stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'harmless': stats.get('harmless', 0),
                    'undetected': stats.get('undetected', 0),
                    'reputation': data.get('reputation', 0),
                    'asn': data.get('asn', ''),
                    'isp': data.get('as_owner', ''),
                    'country': data.get('country', ''),
                    'categories': ', '.join(data.get('categories', [])) if isinstance(data.get('categories'), list) else str(data.get('categories', '')),
                    'community_reputation': data.get('reputation', 0),
                    'detection_ratio': f"{stats.get('malicious', 0)}/{sum(stats.values())}",
                    'last_analysis': data.get('last_analysis_date', ''),
                    'last_modification': data.get('last_modification_date', ''),
                    'tags': ', '.join(data.get('tags', [])) if isinstance(data.get('tags'), list) else str(data.get('tags', '')),
                    'response_time': round(elapsed, 3),
                    'total_engines': sum(stats.values())
                }
            elif response.status_code == 404:
                return {
                    'success': True,
                    'malicious': 0,
                    'suspicious': 0,
                    'harmless': 0,
                    'undetected': 0,
                    'reputation': 0,
                    'asn': '',
                    'isp': '',
                    'country': '',
                    'categories': '',
                    'community_reputation': 0,
                    'detection_ratio': '0/0',
                    'last_analysis': '',
                    'last_modification': '',
                    'tags': '',
                    'response_time': round(elapsed, 3),
                    'total_engines': 0,
                    'not_found': True
                }
            else:
                return {
                    'success': False,
                    'error': f'VirusTotal API returned status {response.status_code}',
                    'response_time': round(elapsed, 3)
                }
        except requests.exceptions.Timeout:
            return {'success': False, 'error': 'VirusTotal API request timed out', 'response_time': 30.0}
        except requests.exceptions.ConnectionError:
            return {'success': False, 'error': 'Could not connect to VirusTotal API', 'response_time': 0.0}
        except Exception as e:
            elapsed = time.time() - start_time
            return {'success': False, 'error': str(e), 'response_time': round(elapsed, 3)}

    def query_domain(self, domain):
        """Query VirusTotal for a domain."""
        start_time = time.time()
        try:
            url = f'{self.BASE_URL}/domains/{domain}'
            response = requests.get(url, headers=self.headers, timeout=30)
            elapsed = time.time() - start_time

            if response.status_code == 200:
                data = response.json().get('data', {}).get('attributes', {})
                stats = data.get('last_analysis_stats', {})
                return {
                    'success': True,
                    'malicious': stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'harmless': stats.get('harmless', 0),
                    'undetected': stats.get('undetected', 0),
                    'reputation': data.get('reputation', 0),
                    'asn': '',
                    'isp': '',
                    'country': '',
                    'categories': ', '.join(data.get('categories', [])) if isinstance(data.get('categories'), list) else str(data.get('categories', '')),
                    'community_reputation': data.get('reputation', 0),
                    'detection_ratio': f"{stats.get('malicious', 0)}/{sum(stats.values())}",
                    'last_analysis': data.get('last_analysis_date', ''),
                    'last_modification': data.get('last_modification_date', ''),
                    'tags': ', '.join(data.get('tags', [])) if isinstance(data.get('tags'), list) else str(data.get('tags', '')),
                    'response_time': round(elapsed, 3),
                    'total_engines': sum(stats.values())
                }
            elif response.status_code == 404:
                return {
                    'success': True,
                    'malicious': 0, 'suspicious': 0, 'harmless': 0, 'undetected': 0,
                    'reputation': 0, 'asn': '', 'isp': '', 'country': '',
                    'categories': '', 'community_reputation': 0,
                    'detection_ratio': '0/0', 'last_analysis': '',
                    'last_modification': '', 'tags': '',
                    'response_time': round(elapsed, 3),
                    'total_engines': 0, 'not_found': True
                }
            else:
                return {
                    'success': False,
                    'error': f'VirusTotal API returned status {response.status_code}',
                    'response_time': round(elapsed, 3)
                }
        except requests.exceptions.Timeout:
            return {'success': False, 'error': 'VirusTotal API request timed out', 'response_time': 30.0}
        except requests.exceptions.ConnectionError:
            return {'success': False, 'error': 'Could not connect to VirusTotal API', 'response_time': 0.0}
        except Exception as e:
            elapsed = time.time() - start_time
            return {'success': False, 'error': str(e), 'response_time': round(elapsed, 3)}

    def query_url(self, url_value):
        """Query VirusTotal for a URL."""
        start_time = time.time()
        try:
            import base64
            url_id = base64.urlsafe_b64encode(url_value.encode()).decode().strip('=')
            api_url = f'{self.BASE_URL}/urls/{url_id}'
            response = requests.get(api_url, headers=self.headers, timeout=30)
            elapsed = time.time() - start_time

            if response.status_code == 200:
                data = response.json().get('data', {}).get('attributes', {})
                stats = data.get('last_analysis_stats', {})
                return {
                    'success': True,
                    'malicious': stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'harmless': stats.get('harmless', 0),
                    'undetected': stats.get('undetected', 0),
                    'reputation': data.get('reputation', 0),
                    'asn': '',
                    'isp': '',
                    'country': '',
                    'categories': ', '.join(data.get('categories', [])) if isinstance(data.get('categories'), list) else str(data.get('categories', '')),
                    'community_reputation': data.get('reputation', 0),
                    'detection_ratio': f"{stats.get('malicious', 0)}/{sum(stats.values())}",
                    'last_analysis': data.get('last_analysis_date', ''),
                    'last_modification': data.get('last_modification_date', ''),
                    'tags': ', '.join(data.get('tags', [])) if isinstance(data.get('tags'), list) else str(data.get('tags', '')),
                    'response_time': round(elapsed, 3),
                    'total_engines': sum(stats.values())
                }
            elif response.status_code == 404:
                return {
                    'success': True,
                    'malicious': 0, 'suspicious': 0, 'harmless': 0, 'undetected': 0,
                    'reputation': 0, 'asn': '', 'isp': '', 'country': '',
                    'categories': '', 'community_reputation': 0,
                    'detection_ratio': '0/0', 'last_analysis': '',
                    'last_modification': '', 'tags': '',
                    'response_time': round(elapsed, 3),
                    'total_engines': 0, 'not_found': True
                }
            else:
                return {
                    'success': False,
                    'error': f'VirusTotal API returned status {response.status_code}',
                    'response_time': round(elapsed, 3)
                }
        except requests.exceptions.Timeout:
            return {'success': False, 'error': 'VirusTotal API request timed out', 'response_time': 30.0}
        except requests.exceptions.ConnectionError:
            return {'success': False, 'error': 'Could not connect to VirusTotal API', 'response_time': 0.0}
        except Exception as e:
            elapsed = time.time() - start_time
            return {'success': False, 'error': str(e), 'response_time': round(elapsed, 3)}

    def query_file_hash(self, file_hash):
        """Query VirusTotal for a file hash."""
        start_time = time.time()
        try:
            url = f'{self.BASE_URL}/files/{file_hash}'
            response = requests.get(url, headers=self.headers, timeout=30)
            elapsed = time.time() - start_time

            if response.status_code == 200:
                data = response.json().get('data', {}).get('attributes', {})
                stats = data.get('last_analysis_stats', {})
                return {
                    'success': True,
                    'malicious': stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'harmless': stats.get('harmless', 0),
                    'undetected': stats.get('undetected', 0),
                    'reputation': data.get('reputation', 0),
                    'asn': '',
                    'isp': '',
                    'country': '',
                    'categories': ', '.join(data.get('popular_threat_classification', {}).get('suggested_threat_label', '')) if data.get('popular_threat_classification') else '',
                    'community_reputation': data.get('reputation', 0),
                    'detection_ratio': f"{stats.get('malicious', 0)}/{sum(stats.values())}",
                    'last_analysis': data.get('last_analysis_date', ''),
                    'last_modification': data.get('last_modification_date', ''),
                    'tags': ', '.join(data.get('tags', [])) if isinstance(data.get('tags'), list) else str(data.get('tags', '')),
                    'response_time': round(elapsed, 3),
                    'total_engines': sum(stats.values()),
                    'file_name': ', '.join(data.get('meaningful_names', [])) if data.get('meaningful_names') else '',
                    'file_type': data.get('type_description', ''),
                    'file_size': data.get('size', 0)
                }
            elif response.status_code == 404:
                return {
                    'success': True,
                    'malicious': 0, 'suspicious': 0, 'harmless': 0, 'undetected': 0,
                    'reputation': 0, 'asn': '', 'isp': '', 'country': '',
                    'categories': '', 'community_reputation': 0,
                    'detection_ratio': '0/0', 'last_analysis': '',
                    'last_modification': '', 'tags': '',
                    'response_time': round(elapsed, 3),
                    'total_engines': 0, 'not_found': True
                }
            else:
                return {
                    'success': False,
                    'error': f'VirusTotal API returned status {response.status_code}',
                    'response_time': round(elapsed, 3)
                }
        except requests.exceptions.Timeout:
            return {'success': False, 'error': 'VirusTotal API request timed out', 'response_time': 30.0}
        except requests.exceptions.ConnectionError:
            return {'success': False, 'error': 'Could not connect to VirusTotal API', 'response_time': 0.0}
        except Exception as e:
            elapsed = time.time() - start_time
            return {'success': False, 'error': str(e), 'response_time': round(elapsed, 3)}

    def query(self, ioc_value, ioc_type):
        """Route to the appropriate query method based on IOC type."""
        if ioc_type == 'ip':
            return self.query_ip(ioc_value)
        elif ioc_type in ('domain', 'hostname'):
            return self.query_domain(ioc_value)
        elif ioc_type == 'url':
            return self.query_url(ioc_value)
        elif ioc_type in ('md5', 'sha1', 'sha256'):
            return self.query_file_hash(ioc_value)
        else:
            return {'success': False, 'error': f'Unsupported IOC type: {ioc_type}'}

    def test_connection(self):
        """Test the VirusTotal API connection."""
        start_time = time.time()
        try:
            url = f'{self.BASE_URL}/users/current'
            response = requests.get(url, headers=self.headers, timeout=10)
            elapsed = time.time() - start_time
            if response.status_code == 200:
                return {
                    'online': True,
                    'response_time': round(elapsed, 3),
                    'status': 'Online'
                }
            elif response.status_code == 401:
                return {
                    'online': False,
                    'response_time': round(elapsed, 3),
                    'status': 'Invalid API Key'
                }
            else:
                return {
                    'online': False,
                    'response_time': round(elapsed, 3),
                    'status': f'Error {response.status_code}'
                }
        except Exception as e:
            return {
                'online': False,
                'response_time': 0.0,
                'status': f'Connection Error: {str(e)}'
            }
