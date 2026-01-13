# Amgad Unified Authentication System

A centralized authentication and user management system for the Amgad ecosystem, powering applications like FutureBridge, Swap, Hiyacom, and ABGD.

## Features

### 🔐 Unified Authentication

- **Single Sign-On (SSO)**: One account for all Amgad services.
- **OAuth 2.0 Provider**: Securely authorize third-party and internal applications.
- **Multi-Factor Authentication (MFA)**: Enhanced security support.
- **Account Linking**: Manage multiple profiles (Personal, Work, Education) under one primary identity.

### 🎓 Dynamic Education System

- **Institution-Specific Data**: Dynamic forms that adapt based on the selected institution type (University, School, Institute) and User Role (Student, Teacher, Manager).
- **Hierarchical Linking**: Link Colleges to Universities or Students to Schools.
- **Management Dashboard**:
  - **Approval Workflow**: Managers can review and approve/reject new member requests.
  - **Direct Invites**: Managers can manually create and link new student/teacher accounts.
- **LMS Integration**: Seamless access to the ABGD Learning Management System for education accounts.

### 🚀 Developer Experience

- **Restful APIs**: Endpoints for user management and OAuth flows.
- **Modern UI**: Arabic-first, RTL-supported interface built with Flask and Vanilla CSS/JS.

## Setup & Installation

1.  **Clone the repository**

    ```bash
    git clone https://github.com/Zeehub333/auth.git
    cd auth/auth
    ```

2.  **Install Dependencies**

    ```bash
    pip install -r requirements.txt
    ```

3.  **Environment Configuration**
    Create a `.env` file or configure your `config.py` with:

    - `SECRET_KEY`: Your application secret.
    - `DATABASE_URL`: PostgreSQL connection string.

4.  **Database Migration**
    Initialize the database schema:

    ```bash
    python migrate.py
    ```

5.  **Run the Application**
    ```bash
    python app.py
    ```
    The server will start at `http://localhost:5000`.

## Tech Stack

- **Backend**: Python, Flask, SQLAlchemy
- **Database**: PostgreSQL
- **Frontend**: HTML5, CSS3, JavaScript (No frameworks)
- **Security**: OAuthLib, Werkzeug Security

## License

Proprietary software for Amgad Ecosystem.
