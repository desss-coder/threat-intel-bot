from database import db
from datetime import datetime


class SearchHistory(db.Model):
    __tablename__ = 'search_history'

    id = db.Column(db.Integer, primary_key=True)
    ioc_value = db.Column(db.String(500), nullable=False, index=True)
    ioc_type = db.Column(db.String(50), nullable=False)
    threat_score = db.Column(db.Integer, default=0)
    risk_level = db.Column(db.String(20), default='Low')
    source = db.Column(db.String(50), default='manual')
    user_id = db.Column(db.Integer, default=1)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'ioc_value': self.ioc_value,
            'ioc_type': self.ioc_type,
            'threat_score': self.threat_score,
            'risk_level': self.risk_level,
            'source': self.source,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
