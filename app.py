from flask import Flask, render_template, redirect, url_for, flash, request, Blueprint, jsonify, make_response
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import os
from models import db, User, OAuthClient, OAuthAuthorizationCode, OAuthToken
from config import Config
from constants import COUNTRIES
import jwt
import datetime
import json

app = Flask(__name__)
app.config.from_object(Config)

db.init_app(app)
login_manager = LoginManager(app)
login_manager.login_view = 'auth.login'

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

auth_bp = Blueprint('auth', __name__)

# Configuration
UPLOAD_FOLDER = 'static/uploads'
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}

def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@auth_bp.route('/')
def index():
    """Default route - redirect to myaccounts"""
    return redirect(url_for('auth.myaccounts'))

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return handle_redirect(current_user)

    if request.method == 'POST':
        username_or_email = request.form.get('username')
        password = request.form.get('password')
        
        # Check if login identifier is email or username
        user = User.query.filter((User.username == username_or_email) | (User.email == username_or_email)).first()
        
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            return handle_redirect(user)
        else:
            flash('Invalid username or password', 'error')

    return render_template('login.html', config={'LANGUAGES': {'ar': 'Arabic', 'en': 'English'}})

@auth_bp.route('/register', methods=['POST'])
def register():
    username = request.form.get('username')
    email = request.form.get('email')
    password = request.form.get('password')
    confirm_password = request.form.get('confirm_password')

    if password != confirm_password:
        flash('Passwords do not match', 'error')
        return redirect(url_for('auth.login'))

    if User.query.filter_by(username=username).first():
        flash('Username already exists', 'error')
        return redirect(url_for('auth.login'))
        
    if User.query.filter_by(email=email).first():
        flash('Email already exists', 'error')
        return redirect(url_for('auth.login'))

    # Determine Account Type and Role based on Email
    domain = email.split('@')[-1].lower()
    role = 'user'
    account_type = 'personal'

    if domain.endswith('amgad.com'):
        account_type = 'personal'
        role = 'personal' # 1 role
    elif domain.endswith('amgad.edu'):
        account_type = 'education'
        role = 'student' # Default, needs update logic or UI selection
    elif domain.endswith('amgad.co'):
        account_type = 'enterprise'
        role = 'role_pending' # Needs selection

    # Create User
    new_user = User(
        username=username,
        email=email,
        password_hash=generate_password_hash(password),
        role=role,
        account_type=account_type
    )
    db.session.add(new_user)
    db.session.commit()
    
    login_user(new_user)
    return handle_redirect(new_user)

@auth_bp.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('auth.login'))

def handle_redirect(user):
    next_url = request.args.get('next')
    return redirect(url_for('auth.myaccounts', next=next_url))
    
    return redirect(url_for('auth.myaccounts')) # Auto navigate to my accounts after login

@auth_bp.route('/dashboard')
@login_required
def dashboard():
    redirect_appname = request.args.get('redirect_appname')
    if redirect_appname:
        redirect_appname = redirect_appname.lower()
        if redirect_appname == 'swap':
            return redirect('https://swap.amgad.ink')
        elif redirect_appname in ['bridge', 'futurebridge']:
            return redirect('https://bridge.amgad.ink')
        elif redirect_appname == 'hiyacom':
            return redirect('https://hiyacom.com')
        elif redirect_appname == 'abgd':
            return redirect('https://abgd.amgad.ink')
            
    return render_template('dashboard.html')

# ============================================================================
# My Accounts - Multi-Account Management
# ============================================================================

@auth_bp.route('/myaccounts')
def myaccounts():
    """View and manage linked accounts"""
    if current_user.is_authenticated:
        accounts = current_user.get_all_accounts()
        return render_template('myaccounts.html', 
                              accounts=accounts, 
                              current_account=current_user)
    else:
        # No accounts yet, show empty state
        return render_template('myaccounts.html', 
                              accounts=[], 
                              current_account=None)

@auth_bp.route('/myaccounts/add', methods=['GET'])
def add_account():
    """Display the multi-step add account wizard"""
    return render_template('add_account.html', countries=COUNTRIES)

@auth_bp.route('/api/institutions/<type>')
def get_institutions(type):
    """API to get institutions for dropdowns (e.g. Universities for College)"""
    institutions = User.query.filter_by(
        account_type='education',
        education_type=type
    ).all()
    
    return jsonify([{
        'id': u.id,
        'name': u.company_name or u.institution or u.username # Fallback logic
    } for u in institutions])

@auth_bp.route('/myaccounts/add/submit', methods=['POST'])
def add_account_submit():
    """Process the multi-step account creation form"""
    # Get form data
    account_type = request.form.get('account_type')
    username = request.form.get('username')
    password = request.form.get('password')
    confirm_password = request.form.get('confirm_password')
    account_label = request.form.get('account_label', 'New Account')
    
    # Personal info
    first_name = request.form.get('first_name')
    last_name = request.form.get('last_name')
    email = request.form.get('email')
    phone = request.form.get('phone')
    country = request.form.get('country')
    
    # MFA preference
    mfa_method = request.form.get('mfa_method', 'none')
    
    # Validation
    if password != confirm_password:
        flash('Passwords do not match', 'error')
        return redirect(url_for('auth.add_account'))
    
    if User.query.filter_by(username=username).first():
        flash('Username already exists', 'error')
        return redirect(url_for('auth.add_account'))
    
    if User.query.filter_by(email=email).first():
        flash('Email already exists', 'error')
        return redirect(url_for('auth.add_account'))
    
    # Determine the primary account (None if not logged in - this is a new primary account)
    primary_id = None
    if current_user.is_authenticated:
        primary_id = current_user.primary_account_id or current_user.id
    
    # Determine Role based on account type
    role_map = {
        'personal': 'personal',
        'education': request.form.get('edu_role', 'student'), # Default, will be overwritten by dynamic role if present
        'enterprise': 'employee'
    }
    
    # Dynamic Education Logic
    education_type = None
    education_entity_id = None
    profile_details = {}
    
    if account_type == 'education':
        education_type = request.form.get('education_type')
        if request.form.get('education_entity_id'):
            education_entity_id = int(request.form.get('education_entity_id'))
            
        # Capture dynamic role if present in form (e.g. from the new JSON schema)
        # The schema uses specific keys for role, but let's assume the form sends a 'role' or 'education_role' field
        if request.form.get('education_role'):
             role_map['education'] = request.form.get('education_role')
             
        # Collection dynamic fields into profile_details
        known_keys = [
            'csrf_token', 'username', 'email', 'password', 'confirm_password', 
            'first_name', 'last_name', 'phone', 'country', 'account_type', 
            'mfa_method', 'account_label', 'education_type', 'education_entity_id',
            'education_role', 'company_name', 'job_title', 'department', 'phone_code'
        ]
        
        for key, value in request.form.items():
            if key not in known_keys and value:
                profile_details[key] = value

    role = role_map.get(account_type, 'user')
    
    # Determine Membership Status
    membership_status = 'approved'
    if account_type == 'education' and education_entity_id:
        # If linking to an existing school/university, status is pending approval
        membership_status = 'pending'
    
    # Create new account
    new_account = User(
        username=username,
        email=email,
        password_hash=generate_password_hash(password),
        role=role,
        account_type=account_type,
        primary_account_id=primary_id,
        account_label=account_label,
        # Profile Data
        first_name=first_name,
        last_name=last_name,
        phone=phone,
        country=country,
        # Education
        education_type=education_type,
        education_entity_id=education_entity_id,
        profile_details=profile_details if profile_details else None,
        education_role=role if account_type == 'education' else None,
        membership_status=membership_status,
        # Enterprise
        company_name=request.form.get('company_name') if account_type == 'enterprise' else None,
        job_title=request.form.get('job_title') if account_type == 'enterprise' else None,
        department=request.form.get('department') if account_type == 'enterprise' else None
    )
    db.session.add(new_account)
    db.session.commit()
    
    # If pending, show message and do NOT login (or login with restricted access)
    if membership_status == 'pending':
        flash('تم إنشاء حسابك بنجاح! حسابك قيد المراجعة من قبل المؤسسة التعليمية.', 'info')
        # If this was a sub-account creation, redirect back to dashboard
        if primary_id:
            return redirect(url_for('auth.myaccounts'))
        else:
             return redirect(url_for('auth.login'))

    # Auto login the new user if approved
    if not current_user.is_authenticated:
        login_user(new_account)
        return redirect(url_for('auth.dashboard'))
    
    flash(f'Account "{account_label}" created successfully!', 'success')
    return redirect(url_for('auth.myaccounts'))

@auth_bp.route('/api/members/pending', methods=['GET'])
@login_required
def get_pending_members():
    """Get pending members for the current logged-in manager"""
    # Assuming current_user is the Education Entity (e.g. School Manager account)
    pending_users = User.query.filter_by(
        education_entity_id=current_user.id,
        membership_status='pending'
    ).all()
    
    return jsonify([{
        'id': u.id,
        'username': u.username,
        'name': f"{u.first_name} {u.last_name}",
        'role': u.profile_details.get('education_role') if u.profile_details else u.education_role
    } for u in pending_users])

@auth_bp.route('/api/members/approve', methods=['POST'])
@login_required
def approve_member():
    data = request.json
    user_id = data.get('user_id')
    print(f"Approving user {user_id} for manager {current_user.id}")
    
    member = User.query.get(user_id)
    if member and member.education_entity_id == current_user.id:
        member.membership_status = 'approved'
        db.session.commit()
        return jsonify({'status': 'success'})
    
    return jsonify({'status': 'error', 'message': 'Unauthorized'}), 403

@auth_bp.route('/api/members/create', methods=['POST'])
@login_required
def create_member():
    """Directly create/invite a member by the Manager"""
    data = request.json
    
    # Check duplicate
    if User.query.filter_by(username=data['username']).first():
        return jsonify({'status': 'error', 'message': 'اسم المستخدم موجود مسبقاً'}), 400
        
    new_member = User(
        username=data['username'],
        email=f"{data['username']}@{current_user.username}.edu", # Mock email
        password_hash=generate_password_hash(data['password']),
        first_name=data['first_name'],
        last_name=data['last_name'],
        account_type='education',
        role='user', # Adjust based on input role
        education_type=current_user.education_type,
        education_entity_id=current_user.id,
        membership_status='approved',
        education_role=data['role'],
        profile_details={'created_by': current_user.username}
    )
    
    db.session.add(new_member)
    db.session.commit()
    
    return jsonify({'status': 'success'})


@auth_bp.route('/myaccounts/link', methods=['GET', 'POST'])
@login_required
def link_account():
    """Link an existing account to the current user's profile group"""
    if request.method == 'POST':
        username_or_email = request.form.get('username')
        password = request.form.get('password')
        
        # Verify credentials
        target_user = User.query.filter((User.username == username_or_email) | (User.email == username_or_email)).first()
        
        if not target_user or not check_password_hash(target_user.password_hash, password):
            flash('Invalid username or password', 'error')
            return render_template('link_account.html')
            
        # Checks
        if target_user.id == current_user.id:
            flash('Cannot link to yourself', 'error')
            return redirect(url_for('auth.myaccounts'))
            
        # Check if already linked to THIS group
        current_primary_id = current_user.primary_account_id or current_user.id
        target_primary_id = target_user.primary_account_id or target_user.id
        
        if current_primary_id == target_primary_id:
             flash('Account is already linked to this profile', 'info')
             return redirect(url_for('auth.myaccounts'))
             
        # Check if target is already part of ANOTHER group
        if target_user.primary_account_id is not None:
             flash('Account is already linked to another profile group. Please unlink it first.', 'error')
             return redirect(url_for('auth.myaccounts'))
             
        # Check if target leads a group
        linked_to_target = User.query.filter_by(primary_account_id=target_user.id).all()
        if linked_to_target:
             flash('Account has its own linked accounts. Cannot nest groups currently.', 'error')
             return redirect(url_for('auth.myaccounts'))
             
        # Proceed with linking
        target_user.primary_account_id = current_primary_id
        db.session.commit()
        
        flash(f'Account {target_user.username} successfully linked!', 'success')
        return redirect(url_for('auth.myaccounts'))
        
    return render_template('link_account.html')


@auth_bp.route('/myaccounts/switch/<int:account_id>')
@login_required
def switch_account(account_id):
    """Switch to a different linked account"""
    # Get all accounts accessible to current user
    all_accounts = current_user.get_all_accounts()
    account_ids = [a.id for a in all_accounts]
    
    # Check for next url
    next_url = request.args.get('next')
    
    if account_id not in account_ids:
        flash('Cannot switch to this account', 'error')
        return redirect(url_for('auth.myaccounts', next=next_url))
    
    target_account = User.query.get(account_id)
    if not target_account or not target_account.is_active:
        flash('Account not found or inactive', 'error')
        return redirect(url_for('auth.myaccounts', next=next_url))
    
    # Log out current and log in target
    logout_user()
    login_user(target_account)
    
    flash(f'Switched to {target_account.account_label} ({target_account.username})', 'success')
    
    if next_url:
        # Generate Token for redirect
        token = jwt.encode({
            'user_id': target_account.id,
            'username': target_account.username,
            'role': target_account.role,
            'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=1)
        }, app.config['SECRET_KEY'], algorithm="HS256")
        
        # Append credentials to next_url
        separator = '&' if '?' in next_url else '?'
        redirect_url = f"{next_url}{separator}auth_state=true&token={token}&user={target_account.username}"
        return redirect(redirect_url)
        
    return redirect(url_for('auth.myaccounts'))

@auth_bp.route('/myaccounts/delete/<int:account_id>', methods=['POST'])
@login_required
def delete_account(account_id):
    """Delete a linked account (cannot delete primary)"""
    # Get all accounts accessible to current user
    all_accounts = current_user.get_all_accounts()
    account_ids = [a.id for a in all_accounts]
    
    if account_id not in account_ids:
        flash('Cannot delete this account', 'error')
        return redirect(url_for('auth.myaccounts'))
    
    target_account = User.query.get(account_id)
    
    # Cannot delete primary account
    if target_account.is_primary_account():
        flash('Cannot delete primary account. Delete linked accounts first.', 'error')
        return redirect(url_for('auth.myaccounts'))
    
    # Cannot delete current account
    if target_account.id == current_user.id:
        flash('Cannot delete the account you are currently using. Switch first.', 'error')
        return redirect(url_for('auth.myaccounts'))
    
    account_label = target_account.account_label
    db.session.delete(target_account)
    db.session.commit()
    
    flash(f'Account "{account_label}" deleted', 'success')
    return redirect(url_for('auth.myaccounts'))

@auth_bp.route('/myaccounts/edit/<int:account_id>', methods=['GET', 'POST'])
@login_required
def edit_account(account_id):
    """Edit account label"""
    all_accounts = current_user.get_all_accounts()
    account_ids = [a.id for a in all_accounts]
    
    if account_id not in account_ids:
        flash('Cannot edit this account', 'error')
        return redirect(url_for('auth.myaccounts'))
    
    target_account = User.query.get(account_id)
    
    if request.method == 'POST':
        account_label = request.form.get('account_label')
        
        # Helper to safely update fields if they exist in form
        if 'first_name' in request.form: target_account.first_name = request.form.get('first_name')
        if 'last_name' in request.form: target_account.last_name = request.form.get('last_name')
        if 'phone' in request.form: target_account.phone = request.form.get('phone')
        if 'country' in request.form: target_account.country = request.form.get('country')
        
        # Handle Profile Image Upload
        if 'profile_image' in request.files:
            file = request.files['profile_image']
            if file and file.filename != '' and allowed_file(file.filename):
                filename = secure_filename(file.filename)
                # Generate unique filename to avoid cache/overwrite issues
                import uuid
                ext = filename.rsplit('.', 1)[1].lower()
                unique_filename = f"{target_account.id}_{uuid.uuid4().hex[:8]}.{ext}"
                
                # Ensure directory exists
                if not os.path.exists(UPLOAD_FOLDER):
                    os.makedirs(UPLOAD_FOLDER)
                    
                file.save(os.path.join(UPLOAD_FOLDER, unique_filename))
                
                # Delete old image if exists
                if target_account.profile_image:
                    old_path = os.path.join(UPLOAD_FOLDER, target_account.profile_image)
                    if os.path.exists(old_path):
                        try:
                            os.remove(old_path)
                        except:
                            pass
                            
                target_account.profile_image = unique_filename
        
        target_account.account_label = account_label
        db.session.commit()
        
        flash('Account updated successfully', 'success')
        return redirect(url_for('auth.myaccounts'))
    
    return render_template('edit_account.html', account=target_account, countries=COUNTRIES)

# Localization Helpers (Placeholder)
@app.context_processor
def inject_conf_var():
    return dict(
        get_locale=lambda: 'ar',
        _=lambda x: x # Dummy translation function
    )

app.register_blueprint(auth_bp, url_prefix='/')

# Register OAuth Blueprint
from oauth import oauth_bp
app.register_blueprint(oauth_bp, url_prefix='/oauth')

# DB Init Script within App context
@app.cli.command("init-db")
def init_db():
    db.create_all()
    print("Database Initialized")

if __name__ == '__main__':
    with app.app_context():
        db.create_all() # Auto-create tables for dev convenience
    app.run(debug=True, port=8000) # Auth service on port 8000
