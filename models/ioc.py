from database import db
from datetime import datetime


class IOC(db.Model):
    __tablename__ = 'iocs'

    id = db.Column(db.Integer, primary_key=True)
    ioc_value = db.Column(db.String(500), nullable=False, index=True)
    ioc_type = db.Column(db.String(50), nullable=False)
    threat_score = db.Column(db.Integer, default=0)
    risk_level = db.Column(db.String(20), default='Low')
    vt_malicious = db.Column(db.Integer, default=0)
    vt_suspicious = db.Column(db.Integer, default=0)
    vt_harmless = db.Column(db.Integer, default=0)
    vt_undetected = db.Column(db.Integer, default=0)
    vt_reputation = db.Column(db.Integer, default=0)
    vt_asn = db.Column(db.String(100), default='')
    vt_isp = db.Column(db.String(200), default='')
    vt_country = db.Column(db.String(100), default='')
    vt_categories = db.Column(db.Text, default='')
    vt_community_reputation = db.Column(db.Integer, default=0)
    vt_detection_ratio = db.Column(db.String(50), default='0/0')
    vt_last_analysis = db.Column(db.String(100), default='')
    vt_last_modification = db.Column(db.String(100), default='')
    vt_tags = db.Column(db.Text, default='')
    abuse_confidence = db.Column(db.Integer, default=0)
    abuse_isp = db.Column(db.String(200), default='')
    abuse_country = db.Column(db.String(100), default='')
    abuse_domain = db.Column(db.String(200), default='')
    abuse_usage_type = db.Column(db.String(100), default='')
    abuse_total_reports = db.Column(db.Integer, default=0)
    abuse_num_reports = db.Column(db.Integer, default=0)
    abuse_last_reported = db.Column(db.String(100), default='')
    abuse_is_public_ip = db.Column(db.Boolean, default=False)
    abuse_is_whitelisted = db.Column(db.Boolean, default=False)
    geo_latitude = db.Column(db.Float, default=0.0)
    geo_longitude = db.Column(db.Float, default=0.0)
    geo_city = db.Column(db.String(100), default='')
    analyst_summary = db.Column(db.Text, default='')
    recommendation = db.Column(db.String(200), default='')
    vt_response_time = db.Column(db.Float, default=0.0)
    abuse_response_time = db.Column(db.Float, default=0.0)
    batch_id = db.Column(db.String(100), default=None)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'ioc_value': self.ioc_value,
            'ioc_type': self.ioc_type,
            'threat_score': self.threat_score,
            'risk_level': self.risk_level,
            'vt_malicious': self.vt_malicious,
            'vt_suspicious': self.vt_suspicious,
            'vt_harmless': self.vt_harmless,
            'vt_undetected': self.vt_undetected,
            'vt_reputation': self.vt_reputation,
            'vt_asn': self.vt_asn,
            'vt_isp': self.vt_isp,
            'vt_country': self.vt_country,
            'vt_categories': self.vt_categories,
            'vt_community_reputation': self.vt_community_reputation,
            'vt_detection_ratio': self.vt_detection_ratio,
            'vt_last_analysis': self.vt_last_analysis,
            'vt_last_modification': self.vt_last_modification,
            'vt_tags': self.vt_tags,
            'abuse_confidence': self.abuse_confidence,
            'abuse_isp': self.abuse_isp,
            'abuse_country': self.abuse_country,
            'abuse_domain': self.abuse_domain,
            'abuse_usage_type': self.abuse_usage_type,
            'abuse_total_reports': self.abuse_total_reports,
            'abuse_num_reports': self.abuse_num_reports,
            'abuse_last_reported': self.abuse_last_reported,
            'abuse_is_public_ip': self.abuse_is_public_ip,
            'abuse_is_whitelisted': self.abuse_is_whitelisted,
            'geo_latitude': self.geo_latitude,
            'geo_longitude': self.geo_longitude,
            'geo_city': self.geo_city,
            'analyst_summary': self.analyst_summary,
            'recommendation': self.recommendation,
            'vt_response_time': self.vt_response_time,
            'abuse_response_time': self.abuse_response_time,
            'batch_id': self.batch_id,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
