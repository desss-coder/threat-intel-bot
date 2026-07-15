import requests
import time
from datetime import datetime


class AbuseIPDBService:
    """Service for querying the AbuseIPDB API v2."""

    BASE_URL = 'https://api.abuseipdb.com/api/v2'

    def __init__(self, api_key):
        self.api_key = api_key
        self.headers = {
            'Key': self.api_key,
            'Accept': 'application/json'
        }

    def query_ip(self, ip_address):
        """Query AbuseIPDB for an IP address."""
        start_time = time.time()
        try:
            url = f'{self.BASE_URL}/check'
            params = {
                'ipAddress': ip_address,
                'maxAgeInDays': 90,
                'verbose': 'true'
            }
            response = requests.get(url, headers=self.headers, params=params, timeout=30)
            elapsed = time.time() - start_time

            if response.status_code == 200:
                data = response.json().get('data', {})
                return {
                    'success': True,
                    'abuse_confidence': data.get('abuseConfidenceScore', 0),
                    'isp': data.get('isp', ''),
                    'country': data.get('countryCode', ''),
                    'domain': data.get('domain', ''),
                    'usage_type': data.get('usageType', ''),
                    'total_reports': data.get('totalReports', 0),
                    'num_reports': data.get('numDistinctUsers', 0),
                    'last_reported': data.get('mostRecentReport', ''),
                    'is_public_ip': data.get('isPublic', False),
                    'is_whitelisted': data.get('isWhitelisted', False),
                    'hostname': data.get('hostnames', []),
                    'response_time': round(elapsed, 3),
                    'ip_address': ip_address
                }
            elif response.status_code == 422:
                return {
                    'success': True,
                    'abuse_confidence': 0,
                    'isp': '', 'country': '', 'domain': '',
                    'usage_type': '', 'total_reports': 0, 'num_reports': 0,
                    'last_reported': '', 'is_public_ip': False, 'is_whitelisted': False,
                    'hostname': [], 'response_time': round(elapsed, 3),
                    'ip_address': ip_address, 'not_found': True
                }
            elif response.status_code == 429:
                return {
                    'success': False,
                    'error': 'AbuseIPDB rate limit exceeded. Please wait before trying again.',
                    'response_time': round(elapsed, 3)
                }
            else:
                return {
                    'success': False,
                    'error': f'AbuseIPDB API returned status {response.status_code}',
                    'response_time': round(elapsed, 3)
                }
        except requests.exceptions.Timeout:
            return {'success': False, 'error': 'AbuseIPDB API request timed out', 'response_time': 30.0}
        except requests.exceptions.ConnectionError:
            return {'success': False, 'error': 'Could not connect to AbuseIPDB API', 'response_time': 0.0}
        except Exception as e:
            elapsed = time.time() - start_time
            return {'success': False, 'error': str(e), 'response_time': round(elapsed, 3)}

    def query(self, ioc_value, ioc_type):
        """Route to the appropriate query method based on IOC type."""
        if ioc_type == 'ip':
            return self.query_ip(ioc_value)
        else:
            # AbuseIPDB only supports IP lookups
            return {
                'success': True,
                'abuse_confidence': 0,
                'isp': '', 'country': '', 'domain': '',
                'usage_type': '', 'total_reports': 0, 'num_reports': 0,
                'last_reported': '', 'is_public_ip': False, 'is_whitelisted': False,
                'hostname': [], 'response_time': 0.0,
                'ip_address': '', 'not_applicable': True
            }

    def test_connection(self):
        """Test the AbuseIPDB API connection."""
        start_time = time.time()
        try:
            url = f'{self.BASE_URL}/check'
            params = {'ipAddress': '8.8.8.8', 'maxAgeInDays': 90}
            response = requests.get(url, headers=self.headers, params=params, timeout=10)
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
            elif response.status_code == 429:
                return {
                    'online': True,
                    'response_time': round(elapsed, 3),
                    'status': 'Rate Limited'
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
