"""
OAuth 2.0 Provider API Endpoints

Implements RFC 6749 (OAuth 2.0) with OpenID Connect userinfo endpoint.
Supports Authorization Code Grant with optional PKCE for mobile/SPA apps.
"""

from flask import Blueprint, request, redirect, url_for, jsonify, render_template, flash
from flask_login import login_required, current_user
from werkzeug.security import generate_password_hash
from models import db, User, OAuthClient, OAuthAuthorizationCode, OAuthToken
from config import Config
import secrets
import hashlib
import base64
import json
from datetime import datetime, timedelta
from functools import wraps

oauth_bp = Blueprint('oauth', __name__)

# Configuration
TOKEN_EXPIRES_IN = getattr(Config, 'OAUTH_TOKEN_EXPIRES_IN', 3600)  # 1 hour
REFRESH_TOKEN_EXPIRES_IN = getattr(Config, 'OAUTH_REFRESH_TOKEN_EXPIRES_IN', 2592000)  # 30 days
CODE_EXPIRES_IN = getattr(Config, 'OAUTH_CODE_EXPIRES_IN', 600)  # 10 minutes


def generate_token(length=32):
    """Generate a cryptographically secure random token"""
    return secrets.token_urlsafe(length)


def generate_client_id():
    """Generate a unique client ID"""
    return secrets.token_urlsafe(24)


def generate_client_secret():
    """Generate a secure client secret"""
    return secrets.token_urlsafe(48)


def verify_pkce(code_verifier, code_challenge, method='S256'):
    """Verify PKCE code challenge"""
    if method == 'S256':
        digest = hashlib.sha256(code_verifier.encode('ascii')).digest()
        computed = base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')
        return computed == code_challenge
    elif method == 'plain':
        return code_verifier == code_challenge
    return False


def oauth_error_response(error, description, status=400):
    """Return RFC 6749 compliant error response"""
    return jsonify({
        'error': error,
        'error_description': description
    }), status


def require_bearer_token(f):
    """Decorator to require valid Bearer token for API endpoints"""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization', '')
        
        if not auth_header.startswith('Bearer '):
            return oauth_error_response('invalid_request', 'Missing or invalid Authorization header', 401)
        
        access_token = auth_header[7:]  # Remove 'Bearer ' prefix
        
        token = OAuthToken.query.filter_by(access_token=access_token).first()
        
        if not token:
            return oauth_error_response('invalid_token', 'Token not found', 401)
        
        if not token.is_valid():
            return oauth_error_response('invalid_token', 'Token is expired or revoked', 401)
        
        # Attach token info to request
        request.oauth_token = token
        request.oauth_user = User.query.get(token.user_id)
        
        return f(*args, **kwargs)
    return decorated


# ============================================================================
# Authorization Endpoint
# ============================================================================

@oauth_bp.route('/authorize', methods=['GET', 'POST'])
def authorize():
    """
    OAuth 2.0 Authorization Endpoint
    
    GET: Display consent page (after login)
    POST: Process user consent decision
    """
    # Validate required parameters
    client_id = request.args.get('client_id')
    redirect_uri = request.args.get('redirect_uri')
    response_type = request.args.get('response_type')
    scope = request.args.get('scope', 'openid profile')
    state = request.args.get('state', '')
    
    # PKCE parameters (optional)
    code_challenge = request.args.get('code_challenge')
    code_challenge_method = request.args.get('code_challenge_method', 'S256')
    
    # Validate response_type
    if response_type != 'code':
        return oauth_error_response('unsupported_response_type', 
                                     'Only response_type=code is supported')
    
    # Validate client
    client = OAuthClient.query.get(client_id)
    if not client:
        return oauth_error_response('invalid_client', 'Unknown client_id')
    
    # Validate redirect_uri
    if not client.validate_redirect_uri(redirect_uri):
        return oauth_error_response('invalid_request', 
                                     'redirect_uri does not match registered URIs')
    
    # Check if user is logged in, redirect to login if not
    if not current_user.is_authenticated:
        # Store OAuth params in session and redirect to login
        next_url = request.url
        return redirect(url_for('auth.login', next=next_url))
    
    # Handle POST - user made consent decision
    if request.method == 'POST':
        decision = request.form.get('decision')
        
        if decision == 'deny':
            # User denied - redirect with error
            error_url = f"{redirect_uri}?error=access_denied&error_description=User+denied+access"
            if state:
                error_url += f"&state={state}"
            return redirect(error_url)
        
        # User approved - generate authorization code
        auth_code = generate_token(32)
        
        # Store authorization code
        code_record = OAuthAuthorizationCode(
            code=auth_code,
            client_id=client_id,
            user_id=current_user.id,
            redirect_uri=redirect_uri,
            scope=scope,
            state=state,
            expires_at=datetime.utcnow() + timedelta(seconds=CODE_EXPIRES_IN),
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method if code_challenge else None
        )
        db.session.add(code_record)
        db.session.commit()
        
        # Redirect back to client with code
        callback_url = f"{redirect_uri}?code={auth_code}"
        if state:
            callback_url += f"&state={state}"
        return redirect(callback_url)
    
    # GET - show consent page
    scopes = scope.split() if scope else ['openid', 'profile']
    scope_descriptions = {
        'openid': 'Verify your identity',
        'profile': 'Access your profile information (username, role)',
        'email': 'Access your email address'
    }
    
    return render_template('consent.html',
                           client=client,
                           scopes=scopes,
                           scope_descriptions=scope_descriptions,
                           redirect_uri=redirect_uri,
                           state=state)


# ============================================================================
# Token Endpoint
# ============================================================================

@oauth_bp.route('/token', methods=['POST'])
def token():
    """
    OAuth 2.0 Token Endpoint
    
    Exchanges authorization code for access token (authorization_code grant)
    Or refreshes access token (refresh_token grant)
    """
    grant_type = request.form.get('grant_type')
    
    if grant_type == 'authorization_code':
        return _handle_authorization_code_grant()
    elif grant_type == 'refresh_token':
        return _handle_refresh_token_grant()
    else:
        return oauth_error_response('unsupported_grant_type',
                                     'Supported grant types: authorization_code, refresh_token')


def _handle_authorization_code_grant():
    """Handle authorization_code grant type"""
    code = request.form.get('code')
    redirect_uri = request.form.get('redirect_uri')
    client_id = request.form.get('client_id')
    client_secret = request.form.get('client_secret')
    code_verifier = request.form.get('code_verifier')  # PKCE
    
    if not code or not client_id:
        return oauth_error_response('invalid_request', 'Missing required parameters')
    
    # Look up authorization code
    auth_code = OAuthAuthorizationCode.query.filter_by(code=code).first()
    
    if not auth_code:
        return oauth_error_response('invalid_grant', 'Invalid authorization code')
    
    if auth_code.used:
        return oauth_error_response('invalid_grant', 'Authorization code already used')
    
    if auth_code.is_expired():
        return oauth_error_response('invalid_grant', 'Authorization code expired')
    
    if auth_code.client_id != client_id:
        return oauth_error_response('invalid_grant', 'Client ID mismatch')
    
    if auth_code.redirect_uri and auth_code.redirect_uri != redirect_uri:
        return oauth_error_response('invalid_grant', 'Redirect URI mismatch')
    
    # Validate client
    client = OAuthClient.query.get(client_id)
    if not client:
        return oauth_error_response('invalid_client', 'Unknown client')
    
    # Check authentication - either client_secret or PKCE
    if auth_code.code_challenge:
        # PKCE flow - verify code_verifier
        if not code_verifier:
            return oauth_error_response('invalid_request', 'code_verifier required for PKCE')
        if not verify_pkce(code_verifier, auth_code.code_challenge, auth_code.code_challenge_method):
            return oauth_error_response('invalid_grant', 'PKCE verification failed')
    else:
        # Standard flow - verify client_secret
        if not client_secret or client.client_secret != client_secret:
            return oauth_error_response('invalid_client', 'Invalid client credentials')
    
    # Mark code as used
    auth_code.used = True
    
    # Generate tokens
    access_token = generate_token(32)
    refresh_token = generate_token(48)
    
    token_record = OAuthToken(
        access_token=access_token,
        refresh_token=refresh_token,
        token_type='Bearer',
        scope=auth_code.scope,
        expires_at=datetime.utcnow() + timedelta(seconds=TOKEN_EXPIRES_IN),
        client_id=client_id,
        user_id=auth_code.user_id
    )
    db.session.add(token_record)
    db.session.commit()
    
    return jsonify({
        'access_token': access_token,
        'token_type': 'Bearer',
        'expires_in': TOKEN_EXPIRES_IN,
        'refresh_token': refresh_token,
        'scope': auth_code.scope
    })


def _handle_refresh_token_grant():
    """Handle refresh_token grant type"""
    refresh_token = request.form.get('refresh_token')
    client_id = request.form.get('client_id')
    client_secret = request.form.get('client_secret')
    
    if not refresh_token or not client_id:
        return oauth_error_response('invalid_request', 'Missing required parameters')
    
    # Validate client
    client = OAuthClient.query.get(client_id)
    if not client:
        return oauth_error_response('invalid_client', 'Unknown client')
    
    # Note: For public clients (PKCE), client_secret validation can be skipped
    # For confidential clients, verify client_secret
    if client_secret and client.client_secret != client_secret:
        return oauth_error_response('invalid_client', 'Invalid client credentials')
    
    # Find token by refresh_token
    token_record = OAuthToken.query.filter_by(
        refresh_token=refresh_token,
        client_id=client_id
    ).first()
    
    if not token_record:
        return oauth_error_response('invalid_grant', 'Invalid refresh token')
    
    if token_record.revoked:
        return oauth_error_response('invalid_grant', 'Token has been revoked')
    
    # Revoke old token
    token_record.revoked = True
    
    # Generate new tokens
    new_access_token = generate_token(32)
    new_refresh_token = generate_token(48)
    
    new_token_record = OAuthToken(
        access_token=new_access_token,
        refresh_token=new_refresh_token,
        token_type='Bearer',
        scope=token_record.scope,
        expires_at=datetime.utcnow() + timedelta(seconds=TOKEN_EXPIRES_IN),
        client_id=client_id,
        user_id=token_record.user_id
    )
    db.session.add(new_token_record)
    db.session.commit()
    
    return jsonify({
        'access_token': new_access_token,
        'token_type': 'Bearer',
        'expires_in': TOKEN_EXPIRES_IN,
        'refresh_token': new_refresh_token,
        'scope': token_record.scope
    })


# ============================================================================
# UserInfo Endpoint (OpenID Connect)
# ============================================================================

@oauth_bp.route('/userinfo', methods=['GET', 'POST'])
@require_bearer_token
def userinfo():
    """
    OpenID Connect UserInfo Endpoint
    
    Returns claims about the authenticated user based on granted scopes.
    """
    user = request.oauth_user
    token = request.oauth_token
    scopes = token.scope.split() if token.scope else []
    
    # Build response based on scopes
    response = {
        'sub': str(user.id)  # Subject - always included
    }
    
    if 'profile' in scopes or 'openid' in scopes:
        response['username'] = user.username
        response['role'] = user.role
        response['account_type'] = user.account_type
    
    if 'email' in scopes:
        response['email'] = user.email
    
    return jsonify(response)


# ============================================================================
# Token Revocation Endpoint (RFC 7009)
# ============================================================================

@oauth_bp.route('/revoke', methods=['POST'])
def revoke():
    """
    Token Revocation Endpoint
    
    Revokes an access token or refresh token.
    """
    token_value = request.form.get('token')
    token_type_hint = request.form.get('token_type_hint', 'access_token')
    client_id = request.form.get('client_id')
    
    if not token_value:
        return oauth_error_response('invalid_request', 'Missing token parameter')
    
    # Find token (try both access and refresh token)
    token_record = None
    
    if token_type_hint == 'refresh_token':
        token_record = OAuthToken.query.filter_by(refresh_token=token_value).first()
    
    if not token_record:
        token_record = OAuthToken.query.filter_by(access_token=token_value).first()
    
    if not token_record:
        token_record = OAuthToken.query.filter_by(refresh_token=token_value).first()
    
    if token_record:
        # Optionally verify client_id matches
        if client_id and token_record.client_id != client_id:
            return oauth_error_response('invalid_client', 'Token does not belong to this client')
        
        token_record.revoked = True
        db.session.commit()
    
    # Always return 200 OK per RFC 7009
    return '', 200


# ============================================================================
# Token Introspection Endpoint (RFC 7662)
# ============================================================================

@oauth_bp.route('/introspect', methods=['POST'])
def introspect():
    """
    Token Introspection Endpoint
    
    Returns metadata about a token including whether it is active.
    """
    token_value = request.form.get('token')
    token_type_hint = request.form.get('token_type_hint', 'access_token')
    
    if not token_value:
        return oauth_error_response('invalid_request', 'Missing token parameter')
    
    # Find token
    token_record = None
    
    if token_type_hint == 'access_token':
        token_record = OAuthToken.query.filter_by(access_token=token_value).first()
    elif token_type_hint == 'refresh_token':
        token_record = OAuthToken.query.filter_by(refresh_token=token_value).first()
    
    # Fallback search
    if not token_record:
        token_record = OAuthToken.query.filter_by(access_token=token_value).first()
    if not token_record:
        token_record = OAuthToken.query.filter_by(refresh_token=token_value).first()
    
    if not token_record or not token_record.is_valid():
        return jsonify({'active': False})
    
    user = User.query.get(token_record.user_id)
    
    return jsonify({
        'active': True,
        'scope': token_record.scope,
        'client_id': token_record.client_id,
        'username': user.username if user else None,
        'token_type': token_record.token_type,
        'exp': int(token_record.expires_at.timestamp()),
        'iat': int(token_record.created_at.timestamp()),
        'sub': str(token_record.user_id)
    })


# ============================================================================
# Client Management Endpoints (Admin)
# ============================================================================

@oauth_bp.route('/clients', methods=['GET', 'POST'])
@login_required
def manage_clients():
    """
    OAuth Client Management
    
    GET: List all clients owned by current user
    POST: Register a new OAuth client
    """
    if request.method == 'GET':
        clients = OAuthClient.query.filter_by(user_id=current_user.id).all()
        return jsonify({
            'clients': [{
                'client_id': c.id,
                'client_name': c.client_name,
                'redirect_uris': c.get_redirect_uris(),
                'allowed_scopes': c.allowed_scopes,
                'created_at': c.created_at.isoformat()
            } for c in clients]
        })
    
    # POST - Register new client
    data = request.get_json() or request.form
    
    client_name = data.get('client_name')
    redirect_uris = data.get('redirect_uris', [])
    
    if not client_name:
        return oauth_error_response('invalid_request', 'client_name is required')
    
    if not redirect_uris:
        return oauth_error_response('invalid_request', 'At least one redirect_uri is required')
    
    # Handle both list and string input for redirect_uris
    if isinstance(redirect_uris, str):
        redirect_uris = [redirect_uris]
    
    client_id = generate_client_id()
    client_secret = generate_client_secret()
    
    client = OAuthClient(
        id=client_id,
        client_secret=client_secret,
        client_name=client_name,
        redirect_uris=json.dumps(redirect_uris),
        allowed_scopes=data.get('allowed_scopes', 'openid profile email'),
        user_id=current_user.id
    )
    db.session.add(client)
    db.session.commit()
    
    return jsonify({
        'client_id': client_id,
        'client_secret': client_secret,  # Only shown once!
        'client_name': client_name,
        'redirect_uris': redirect_uris,
        'allowed_scopes': client.allowed_scopes,
        'message': 'Store the client_secret securely - it will not be shown again!'
    }), 201


@oauth_bp.route('/clients/<client_id>', methods=['GET', 'DELETE'])
@login_required
def manage_client(client_id):
    """
    Manage a specific OAuth client
    
    GET: Get client details (without secret)
    DELETE: Delete the client
    """
    client = OAuthClient.query.get(client_id)
    
    if not client:
        return oauth_error_response('not_found', 'Client not found', 404)
    
    if client.user_id != current_user.id:
        return oauth_error_response('forbidden', 'Access denied', 403)
    
    if request.method == 'GET':
        return jsonify({
            'client_id': client.id,
            'client_name': client.client_name,
            'redirect_uris': client.get_redirect_uris(),
            'allowed_scopes': client.allowed_scopes,
            'created_at': client.created_at.isoformat()
        })
    
    # DELETE
    # Clean up associated tokens and codes
    OAuthToken.query.filter_by(client_id=client_id).delete()
    OAuthAuthorizationCode.query.filter_by(client_id=client_id).delete()
    db.session.delete(client)
    db.session.commit()
    
    return '', 204


# ============================================================================
# Well-Known Configuration (OpenID Connect Discovery)
# ============================================================================

@oauth_bp.route('/.well-known/openid-configuration', methods=['GET'])
def openid_configuration():
    """
    OpenID Connect Discovery endpoint
    
    Returns the OAuth/OIDC server configuration.
    """
    base_url = request.host_url.rstrip('/')
    
    return jsonify({
        'issuer': base_url,
        'authorization_endpoint': f'{base_url}/oauth/authorize',
        'token_endpoint': f'{base_url}/oauth/token',
        'userinfo_endpoint': f'{base_url}/oauth/userinfo',
        'revocation_endpoint': f'{base_url}/oauth/revoke',
        'introspection_endpoint': f'{base_url}/oauth/introspect',
        'response_types_supported': ['code'],
        'grant_types_supported': ['authorization_code', 'refresh_token'],
        'scopes_supported': ['openid', 'profile', 'email'],
        'token_endpoint_auth_methods_supported': ['client_secret_post'],
        'code_challenge_methods_supported': ['S256', 'plain']
    })
