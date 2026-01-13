"""
Database migration script to add multi-account columns
"""
from app import app, db
from sqlalchemy import text

def migrate():
    with app.app_context():
        try:
            # Add new columns to existing users table
            db.session.execute(text("""
                ALTER TABLE users 
                ADD COLUMN IF NOT EXISTS primary_account_id INTEGER REFERENCES users(id)
            """))
            print("Added primary_account_id column")
            
            db.session.execute(text("""
                ALTER TABLE users 
                ADD COLUMN IF NOT EXISTS account_label VARCHAR(50) DEFAULT 'Default'
            """))
            print("Added account_label column")
            
            db.session.execute(text("""
                ALTER TABLE users 
                ADD COLUMN IF NOT EXISTS is_active BOOLEAN DEFAULT TRUE
            """))
            print("Added is_active column")

            # Profile columns
            columns = [
                ("first_name", "VARCHAR(50)"),
                ("last_name", "VARCHAR(50)"),
                ("phone", "VARCHAR(20)"),
                ("country", "VARCHAR(2)"),
                ("institution", "VARCHAR(100)"),
                ("education_role", "VARCHAR(50)"),
                ("education_country", "VARCHAR(2)"),
                ("company_name", "VARCHAR(100)"),
                ("job_title", "VARCHAR(100)"),
                ("department", "VARCHAR(100)")
            ]
            
            for col_name, col_type in columns:
                db.session.execute(text(f"""
                    ALTER TABLE users 
                    ADD COLUMN IF NOT EXISTS {col_name} {col_type}
                """))
                print(f"Added {col_name} column")
            
            # Profile Image
            db.session.execute(text("""
                ALTER TABLE users 
                ADD COLUMN IF NOT EXISTS profile_image VARCHAR(200)
            """))
            print("Added profile_image column")

            # Dynamic Education Columns
            db.session.execute(text("""
                ALTER TABLE users 
                ADD COLUMN IF NOT EXISTS education_type VARCHAR(50)
            """))
            
            db.session.execute(text("""
                ALTER TABLE users 
                ADD COLUMN IF NOT EXISTS education_entity_id INTEGER REFERENCES users(id)
            """))
            
            db.session.execute(text("""
                ALTER TABLE users 
                ADD COLUMN IF NOT EXISTS profile_details JSON
            """))
            
            db.session.execute(text("""
                ALTER TABLE users 
                ADD COLUMN IF NOT EXISTS membership_status VARCHAR(20) DEFAULT 'approved'
            """))
            print("Added Dynamic Education columns")

            db.session.commit()
            print("\n✓ Migration completed successfully!")
            
        except Exception as e:
            print(f"Error during migration: {e}")
            db.session.rollback()
            raise

if __name__ == "__main__":
    migrate()
