from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from datetime import datetime

db = SQLAlchemy()

class User(UserMixin, db.Model):
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(50), nullable=False, default='user')
    account_type = db.Column(db.String(50), nullable=False) # personal, education, enterprise
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # For linked accounts - primary account reference (null if this IS a primary account)
    primary_account_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    account_label = db.Column(db.String(50), default='Default')  # e.g., "Personal", "Work", "School"
    is_active = db.Column(db.Boolean, default=True)
    
    # Profile Information
    first_name = db.Column(db.String(50))
    last_name = db.Column(db.String(50))
    phone = db.Column(db.String(20))
    country = db.Column(db.String(2))  # ISO alpha-2 code
    profile_image = db.Column(db.String(200)) # Path to profile image
    
    # Education specific
    education_type = db.Column(db.String(50)) # school, university, college, institute
    education_entity_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True) # Parent institution
    profile_details = db.Column(db.JSON) # JSON storage for dynamic fields
    membership_status = db.Column(db.String(20), default='approved') # approved (default), pending, rejected
    
    institution = db.Column(db.String(100)) # Legacy, keep for backward compat or migrate later
    education_role = db.Column(db.String(50))
    education_country = db.Column(db.String(2))
    
    # Enterprise specific
    company_name = db.Column(db.String(100))
    job_title = db.Column(db.String(100))
    department = db.Column(db.String(100))
    
    # Relationships
    linked_accounts = db.relationship('User', backref=db.backref('primary_account', remote_side=[id]),
                                       foreign_keys=[primary_account_id])
    
    # Hierarchy Relationship (e.g. College -> University)
    education_entity = db.relationship('User', remote_side=[id], foreign_keys=[education_entity_id])

    def __repr__(self):
        return f'<User {self.username}>'
    
    def get_all_accounts(self):
        """Get all accounts linked to this user (including self)"""
        if self.primary_account_id:
            # This is a linked account, get primary and all its linked
            primary = User.query.get(self.primary_account_id)
            return [primary] + primary.linked_accounts
        else:
            # This is a primary account
            return [self] + self.linked_accounts
    
    def is_primary_account(self):
        """Check if this is a primary account"""
        return self.primary_account_id is None


class OAuthClient(db.Model):
    """Registered OAuth 2.0 client applications"""
    __tablename__ = 'oauth_clients'
    
    id = db.Column(db.String(48), primary_key=True)  # client_id
    client_secret = db.Column(db.String(120), nullable=False)
    client_name = db.Column(db.String(100), nullable=False)
    redirect_uris = db.Column(db.Text, nullable=False)  # JSON array of allowed redirect URIs
    allowed_scopes = db.Column(db.Text, default='openid profile email')
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'))  # Owner of this client
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Relationships
    owner = db.relationship('User', backref='oauth_clients')
    
    def get_redirect_uris(self):
        import json
        return json.loads(self.redirect_uris) if self.redirect_uris else []
    
    def validate_redirect_uri(self, redirect_uri):
        return redirect_uri in self.get_redirect_uris()
    
    def __repr__(self):
        return f'<OAuthClient {self.client_name}>'


class OAuthAuthorizationCode(db.Model):
    """Temporary authorization codes for OAuth flow"""
    __tablename__ = 'oauth_authorization_codes'
    
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(120), unique=True, nullable=False)
    client_id = db.Column(db.String(48), db.ForeignKey('oauth_clients.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    redirect_uri = db.Column(db.Text)
    scope = db.Column(db.Text)
    state = db.Column(db.String(256))  # For CSRF protection
    expires_at = db.Column(db.DateTime, nullable=False)
    code_challenge = db.Column(db.String(128))  # PKCE support
    code_challenge_method = db.Column(db.String(10))  # S256 or plain
    used = db.Column(db.Boolean, default=False)
    
    # Relationships
    client = db.relationship('OAuthClient', backref='authorization_codes')
    user = db.relationship('User', backref='authorization_codes')
    
    def is_expired(self):
        return datetime.utcnow() > self.expires_at
    
    def __repr__(self):
        return f'<OAuthAuthorizationCode {self.code[:8]}...>'


class OAuthToken(db.Model):
    """Access and refresh tokens for OAuth"""
    __tablename__ = 'oauth_tokens'
    
    id = db.Column(db.Integer, primary_key=True)
    access_token = db.Column(db.String(255), unique=True, nullable=False)
    refresh_token = db.Column(db.String(255), unique=True)
    token_type = db.Column(db.String(40), default='Bearer')
    scope = db.Column(db.Text)
    expires_at = db.Column(db.DateTime, nullable=False)
    client_id = db.Column(db.String(48), db.ForeignKey('oauth_clients.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    revoked = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Relationships
    client = db.relationship('OAuthClient', backref='tokens')
    user = db.relationship('User', backref='oauth_tokens')
    
    def is_expired(self):
        return datetime.utcnow() > self.expires_at
    
    def is_valid(self):
        return not self.revoked and not self.is_expired()
    
    def __repr__(self):
        return f'<OAuthToken {self.access_token[:8]}...>'
