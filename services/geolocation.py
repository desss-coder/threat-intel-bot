"""Geolocation service for IP addresses using ip-api.com free API."""

import requests
import time


class GeolocationService:
    """Provides geolocation data for IP addresses."""

    API_URL = 'http://ip-api.com/json/'

    def query(self, ip_address):
        """Get geolocation data for an IP address."""
        try:
            url = f'{self.API_URL}{ip_address}'
            response = requests.get(url, timeout=10)
            if response.status_code == 200:
                data = response.json()
                if data.get('status') == 'success':
                    return {
                        'success': True,
                        'latitude': data.get('lat', 0.0),
                        'longitude': data.get('lon', 0.0),
                        'city': data.get('city', ''),
                        'country': data.get('country', ''),
                        'country_code': data.get('countryCode', ''),
                        'region': data.get('regionName', ''),
                        'isp': data.get('isp', ''),
                        'org': data.get('org', ''),
                        'as': data.get('as', ''),
                        'timezone': data.get('timezone', '')
                    }
                else:
                    return {
                        'success': False,
                        'error': data.get('message', 'Query failed'),
                        'latitude': 0.0,
                        'longitude': 0.0,
                        'city': '',
                        'country': ''
                    }
            else:
                return {
                    'success': False,
                    'error': f'API returned status {response.status_code}',
                    'latitude': 0.0,
                    'longitude': 0.0,
                    'city': '',
                    'country': ''
                }
        except Exception as e:
            return {
                'success': False,
                'error': str(e),
                'latitude': 0.0,
                'longitude': 0.0,
                'city': '',
                'country': ''
            }
