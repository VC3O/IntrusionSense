from .extensions import db
from datetime import datetime

class User(db.Model):
    """
    Defines the User table for IAM Authentication and Role-Based Access.
    Matches ERD 'Users' Entity.
    """
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)  # ERD: UserID
    username = db.Column(db.String(20), unique=True, nullable=False)
    password_hash = db.Column(db.String(60), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    name = db.Column(db.String(50), nullable=False)

    # Relationship: A user can review/acknowledge multiple alerts
    alerts_reviewed = db.relationship('AlertLog', backref='reviewer', lazy=True)

    def __repr__(self):
        return f"User('{self.username}', '{self.role}')"


class TrafficFlow(db.Model):
    """
    Stores the ingested metadata of simulated network traffic flows.
    Matches ERD 'TrafficFlows' Entity.
    """
    __tablename__ = 'traffic_flows'
    id = db.Column(db.Integer, primary_key=True)  # ERD: FlowID
    source_ip = db.Column(db.String(45), nullable=False)
    dest_ip = db.Column(db.String(45), nullable=False)
    protocol = db.Column(db.String(10), nullable=False)
    duration = db.Column(db.Float, nullable=False)

    # Relationship: A specific network flow triggers a specific intrusion alert (1-to-1)
    alert = db.relationship('AlertLog', backref='flow_data', uselist=False, lazy=True)

    def __repr__(self):
        return f"TrafficFlow('{self.source_ip}' -> '{self.dest_ip}')"


class AlertLog(db.Model):
    """
    The central record for compliance and security monitoring.
    Matches ERD 'AlertLogs' Entity.
    """
    __tablename__ = 'alert_logs'
    id = db.Column(db.Integer, primary_key=True)  # ERD: AlertID
    
    # Foreign Keys linking to the Traffic Flow and the User who reviews it
    flow_id = db.Column(db.Integer, db.ForeignKey('traffic_flows.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)  # ERD: ReviewedBy
    
    prediction_label = db.Column(db.String(50), nullable=False)
    risk_level = db.Column(db.String(20), nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    def __repr__(self):
        return f"AlertLog('{self.risk_level}', '{self.prediction_label}')"