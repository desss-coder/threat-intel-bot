from database import db
from datetime import datetime


class APILog(db.Model):
    __tablename__ = 'api_logs'

    id = db.Column(db.Integer, primary_key=True)
    api_name = db.Column(db.String(50), nullable=False)
    status = db.Column(db.String(20), default='unknown')
    response_time = db.Column(db.Float, default=0.0)
    endpoint = db.Column(db.String(200), default='')
    error_message = db.Column(db.Text, default='')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'api_name': self.api_name,
            'status': self.status,
            'response_time': self.response_time,
            'endpoint': self.endpoint,
            'error_message': self.error_message,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
