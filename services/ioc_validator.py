import re
import ipaddress
from urllib.parse import urlparse


class IOCValidator:
    """Validates and classifies Indicators of Compromise."""

    IPV4_REGEX = re.compile(
        r'^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$'
    )

    DOMAIN_REGEX = re.compile(
        r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    )

    MD5_REGEX = re.compile(r'^[a-fA-F0-9]{32}$')
    SHA1_REGEX = re.compile(r'^[a-fA-F0-9]{40}$')
    SHA256_REGEX = re.compile(r'^[a-fA-F0-9]{64}$')

    @staticmethod
    def classify(ioc):
        """Classify an IOC and return its type."""
        ioc = ioc.strip()

        if not ioc:
            return None

        # Check for URL
        if ioc.startswith(('http://', 'https://', 'ftp://')):
            parsed = urlparse(ioc)
            if parsed.netloc:
                return 'url'

        # Check for IP address
        if IOCValidator.IPV4_REGEX.match(ioc):
            try:
                ipaddress.ip_address(ioc)
                return 'ip'
            except ValueError:
                pass

        # Check for file hashes
        if IOCValidator.SHA256_REGEX.match(ioc):
            return 'sha256'
        if IOCValidator.SHA1_REGEX.match(ioc):
            return 'sha1'
        if IOCValidator.MD5_REGEX.match(ioc):
            return 'md5'

        # Check for domain
        if IOCValidator.DOMAIN_REGEX.match(ioc):
            return 'domain'

        # Check for hostname (less strict than domain)
        hostname_pattern = re.compile(
            r'^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$'
        )
        if hostname_pattern.match(ioc) and '.' in ioc:
            return 'hostname'

        # Check for URL without scheme
        if '/' in ioc and '.' in ioc.split('/')[0]:
            return 'url'

        return None

    @staticmethod
    def validate(ioc):
        """Validate an IOC and return (is_valid, ioc_type)."""
        ioc_type = IOCValidator.classify(ioc)
        if ioc_type:
            return True, ioc_type
        return False, None

    @staticmethod
    def sanitize(ioc):
        """Sanitize IOC input to prevent injection attacks."""
        ioc = ioc.strip()
        # Remove any script tags or dangerous characters
        ioc = re.sub(r'<[^>]*>', '', ioc)
        ioc = ioc.replace(';', '').replace('--', '').replace("'", '').replace('"', '')
        return ioc

    @staticmethod
    def parse_multiple(iocs_str):
        """Parse a comma-separated string of IOCs."""
        results = []
        if not iocs_str:
            return results
        for ioc in iocs_str.split(','):
            ioc = ioc.strip()
            if ioc:
                is_valid, ioc_type = IOCValidator.validate(ioc)
                if is_valid:
                    results.append({
                        'value': IOCValidator.sanitize(ioc),
                        'type': ioc_type,
                        'valid': True
                    })
                else:
                    results.append({
                        'value': ioc,
                        'type': None,
                        'valid': False
                    })
        return results
