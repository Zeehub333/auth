import os

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'dev-secret-key-change-in-prod'
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or \
        'postgresql://neondb_owner:npg_dRCnWgt4h3QO@ep-snowy-shadow-ah51jkm8-pooler.c-3.us-east-1.aws.neon.tech/neondb?sslmode=require'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # OAuth Configuration
    OAUTH_TOKEN_EXPIRES_IN = 3600  # 1 hour
    OAUTH_REFRESH_TOKEN_EXPIRES_IN = 2592000  # 30 days
    OAUTH_CODE_EXPIRES_IN = 600  # 10 minutes
