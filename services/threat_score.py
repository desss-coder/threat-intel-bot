"""Threat Score Engine - Calculates a composite threat score from 0-100."""


class ThreatScoreEngine:
    """Calculates threat scores based on VirusTotal and AbuseIPDB results."""

    # Risk level thresholds
    LOW_MAX = 20
    MEDIUM_MAX = 50
    HIGH_MAX = 80
    # CRITICAL is 81-100

    RISK_LEVELS = {
        'Low': {'min': 0, 'max': 20, 'color': '#28a745', 'icon': 'fa-shield-alt'},
        'Medium': {'min': 21, 'max': 50, 'color': '#ffc107', 'icon': 'fa-exclamation-triangle'},
        'High': {'min': 51, 'max': 80, 'color': '#fd7e14', 'icon': 'fa-exclamation-circle'},
        'Critical': {'min': 81, 'max': 100, 'color': '#dc3545', 'icon': 'fa-skull-crossbones'}
    }

    @staticmethod
    def calculate(vt_result, abuse_result):
        """
        Calculate a composite threat score from 0-100.
        
        Scoring factors:
        - VirusTotal malicious detections (0-40 points)
        - VirusTotal suspicious detections (0-10 points)
        - AbuseIPDB confidence score (0-30 points)
        - VirusTotal reputation (0-10 points)
        - AbuseIPDB total reports (0-10 points)
        """
        score = 0

        # VirusTotal malicious detections (0-40 points)
        vt_malicious = vt_result.get('malicious', 0) if vt_result.get('success') else 0
        vt_total = vt_result.get('total_engines', 1) if vt_result.get('total_engines', 0) > 0 else 1
        vt_ratio = vt_malicious / vt_total
        vt_malicious_score = min(vt_ratio * 40, 40)
        score += vt_malicious_score

        # VirusTotal suspicious detections (0-10 points)
        vt_suspicious = vt_result.get('suspicious', 0) if vt_result.get('success') else 0
        vt_suspicious_score = min((vt_suspicious / vt_total) * 10, 10)
        score += vt_suspicious_score

        # AbuseIPDB confidence score (0-30 points)
        if abuse_result.get('success') and not abuse_result.get('not_applicable'):
            abuse_confidence = abuse_result.get('abuse_confidence', 0)
            abuse_score = (abuse_confidence / 100) * 30
            score += abuse_score

        # VirusTotal reputation (0-10 points)
        vt_reputation = vt_result.get('reputation', 0) if vt_result.get('success') else 0
        if vt_reputation < 0:
            rep_score = min(abs(vt_reputation) / 10, 10)
        else:
            rep_score = 0
        score += rep_score

        # AbuseIPDB total reports (0-10 points)
        if abuse_result.get('success') and not abuse_result.get('not_applicable'):
            total_reports = abuse_result.get('total_reports', 0)
            reports_score = min(total_reports / 10, 10)
            score += reports_score

        # Clamp to 0-100
        score = max(0, min(100, round(score)))
        return score

    @staticmethod
    def get_risk_level(score):
        """Get the risk level for a given score."""
        if score <= ThreatScoreEngine.LOW_MAX:
            return 'Low'
        elif score <= ThreatScoreEngine.MEDIUM_MAX:
            return 'Medium'
        elif score <= ThreatScoreEngine.HIGH_MAX:
            return 'High'
        else:
            return 'Critical'

    @staticmethod
    def get_risk_color(score):
        """Get the color for a given threat score."""
        level = ThreatScoreEngine.get_risk_level(score)
        return ThreatScoreEngine.RISK_LEVELS[level]['color']

    @staticmethod
    def get_risk_icon(score):
        """Get the icon for a given threat score."""
        level = ThreatScoreEngine.get_risk_level(score)
        return ThreatScoreEngine.RISK_LEVELS[level]['icon']

    @staticmethod
    def get_recommendation(score):
        """Generate a recommendation based on the threat score."""
        if score <= 20:
            return 'Whitelist - No threat detected. Continue monitoring.'
        elif score <= 50:
            return 'Continue Monitoring - Some suspicious indicators. Investigate further.'
        elif score <= 80:
            return 'Investigate Further - High risk indicators detected. Escalate to SOC.'
        else:
            return 'Block Immediately - Critical threat detected. Immediate blocking and incident investigation required.'

    @staticmethod
    def generate_summary(ioc_value, ioc_type, vt_result, abuse_result, threat_score, risk_level):
        """Generate an AI analyst summary."""
        parts = []

        # IOC introduction
        type_names = {
            'ip': 'IP address',
            'domain': 'domain',
            'hostname': 'hostname',
            'url': 'URL',
            'md5': 'MD5 hash',
            'sha1': 'SHA1 hash',
            'sha256': 'SHA256 hash'
        }
        ioc_name = type_names.get(ioc_type, 'indicator')
        parts.append(f"The submitted {ioc_name} {ioc_value} has been analyzed.")

        # VirusTotal findings
        if vt_result.get('success') and not vt_result.get('not_found'):
            vt_mal = vt_result.get('malicious', 0)
            vt_sus = vt_result.get('suspicious', 0)
            vt_harm = vt_result.get('harmless', 0)
            vt_total = vt_result.get('total_engines', 0)
            vt_rep = vt_result.get('reputation', 0)

            if vt_mal > 0:
                parts.append(f"VirusTotal detection: {vt_mal} out of {vt_total} antivirus engines flagged this indicator as malicious.")
            elif vt_sus > 0:
                parts.append(f"VirusTotal detection: {vt_sus} out of {vt_total} engines flagged this as suspicious, with {vt_mal} malicious detections.")
            else:
                parts.append(f"VirusTotal detection: No malicious detections found across {vt_total} engines.")

            if vt_result.get('country'):
                parts.append(f"Geolocation: {vt_result.get('country')}.")
            if vt_result.get('isp'):
                parts.append(f"ISP: {vt_result.get('isp')}.")
            if vt_result.get('asn'):
                parts.append(f"ASN: {vt_result.get('asn')}.")
            if vt_rep < 0:
                parts.append(f"Community reputation is negative ({vt_rep}).")
        elif vt_result.get('not_found'):
            parts.append("VirusTotal: No existing analysis found for this indicator.")
        else:
            parts.append(f"VirusTotal: Query failed - {vt_result.get('error', 'Unknown error')}.")

        # AbuseIPDB findings
        if abuse_result.get('success') and not abuse_result.get('not_applicable') and not abuse_result.get('not_found'):
            abuse_conf = abuse_result.get('abuse_confidence', 0)
            total_rep = abuse_result.get('total_reports', 0)
            if abuse_conf > 0:
                parts.append(f"AbuseIPDB assigns an abuse confidence score of {abuse_conf}%, with {total_rep} total reports.")
            else:
                parts.append(f"AbuseIPDB shows no abuse reports (confidence score: {abuse_conf}%).")
            if abuse_result.get('is_whitelisted'):
                parts.append("This IP is whitelisted on AbuseIPDB.")
        elif abuse_result.get('not_applicable'):
            pass  # AbuseIPDB only supports IP lookups
        elif abuse_result.get('not_found'):
            parts.append("AbuseIPDB: No reports found for this IP.")
        else:
            parts.append(f"AbuseIPDB: Query failed - {abuse_result.get('error', 'Unknown error')}.")

        # Risk assessment
        parts.append(f"Based on the combined intelligence, the indicator presents a {risk_level} Risk with a threat score of {threat_score}/100.")

        # Recommendation
        recommendation = ThreatScoreEngine.get_recommendation(threat_score)
        if threat_score > 80:
            parts.append(f"Immediate blocking and incident investigation are recommended.")
        elif threat_score > 50:
            parts.append(f"Further investigation and potential escalation to SOC is recommended.")
        elif threat_score > 20:
            parts.append(f"Continue monitoring and investigate if additional indicators emerge.")
        else:
            parts.append(f"No immediate action required. The indicator appears safe.")

        return ' '.join(parts)
