# Jovian Project - Comprehensive Security Analysis Platform

## 📋 Table of Contents
- [Overview](#overview)
- [Architecture](#architecture)
- [Core Components](#core-components)
- [Security Analysis Modules](#security-analysis-modules)
- [Technology Stack](#technology-stack)
- [Installation & Setup](#installation--setup)
- [API Documentation](#api-documentation)
- [Development Guide](#development-guide)
- [Database Schema](#database-schema)
- [Security Features](#security-features)
- [Monitoring & Logging](#monitoring--logging)
- [Future Enhancements](#future-enhancements)

## 🌟 Overview

The Jovian Project is a comprehensive, containerized security analysis platform designed to provide end-to-end application security testing. It integrates multiple security analysis methodologies including Static Application Security Testing (SAST), Dynamic Application Security Testing (DAST), Software Composition Analysis (SCA), and Threat Modeling into a unified platform.

### Key Features
- **Multi-layered Security Analysis**: SAST, DAST, SCA, and Threat Modeling
- **AI-Powered Code Analysis**: Leverages AI for intelligent vulnerability detection
- **Real-time Threat Modeling**: Automated STRIDE-based threat identification
- **Interactive Dashboards**: Angular-based frontend with real-time data visualization
- **Containerized Architecture**: Docker-based deployment for scalability
- **RESTful APIs**: Comprehensive API layer for integration
- **MongoDB Integration**: Scalable NoSQL database for analysis results
- **Automated Reporting**: Detailed vulnerability reports with severity classification

## 🏗️ Architecture

The Jovian Project follows a microservices architecture with the following components:

```
┌─────────────────────────────────────────────────────────────┐
│                     Frontend (Angular)                      │
│                    Port: 4200                              │
└─────────────────────┬───────────────────────────────────────┘
                      │ HTTP/REST API
┌─────────────────────▼───────────────────────────────────────┐
│                 Backend (Flask)                            │
│                    Port: 5166                             │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────────────┐  │
│  │    Auth     │ │   Threat    │ │      SAST          │  │
│  │   Module    │ │  Modeling   │ │   Analysis         │  │
│  └─────────────┘ └─────────────┘ └─────────────────────┘  │
└─────────────────────┬───────────────────────────────────────┘
                      │
┌─────────────────────▼───────────────────────────────────────┐
│              Security Analysis Services                     │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────────────┐  │
│  │    DAST     │ │     SCA     │ │     Database        │  │
│  │ Port: 8000  │ │ Port: 9000  │ │   MongoDB:27017     │  │
│  └─────────────┘ └─────────────┘ │ Mongo-Express:8081  │  │
│                                  └─────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

### Component Communication
- **Frontend ↔ Backend**: REST API calls over HTTP
- **Backend ↔ Security Services**: Internal API communication
- **All Services ↔ Database**: MongoDB connections
- **Container Orchestration**: Docker Compose networking

## 🔧 Core Components

### 1. Frontend (Angular Application)
**Location**: `Docker/Jovian-Project-Frontend/`

**Technology Stack**:
- Angular 19.2.0
- Angular Material UI
- TailwindCSS for styling
- Chart.js for data visualization
- TypeScript for type safety

**Features**:
- Responsive dashboard interface
- Real-time data visualization
- User authentication and authorization
- Interactive vulnerability reports
- Threat modeling diagrams
- Security scan management

### 2. Backend (Flask Application)
**Location**: `Docker/Jovian-Project-Backend-OpenRouter/`

**Core Modules**:
- **Authentication Module** (`routes/auth.py`): JWT-based user authentication
- **Information Module** (`routes/info.py`): Project and scan metadata management
- **Threat Modeling** (`routes/threat.py`): STRIDE-based threat analysis
- **SAST Module** (`routes/sast.py`): Static code analysis endpoints
- **Pipeline Module** (`routes/pipeline.py`): Orchestrates multi-stage security analysis

**Key Features**:
- RESTful API design
- JWT-based authentication
- MongoDB ODM with MongoEngine
- Comprehensive logging
- Error handling and validation
- CORS support for cross-origin requests

### 3. DAST (Dynamic Application Security Testing)
**Location**: `Docker/NewDAST/`

**Integrated Tools**:
- **Technology Detection**: WhatWeb, WafW00f, Nuclei, webanalyze
- **Web Crawling**: Katana, HawkCrawler, GoSpider
- **HTTP Analysis**: HTTPX
- **Fuzzing**: FFuF, Nuclei fuzzing templates
- **Vulnerability Scanning**: OWASP ZAP
- **CMS Analysis**: CMSeeK, WPScan
- **JavaScript Analysis**: LinkFinder, SecretFinder

**Capabilities**:
- Automated web application scanning
- Technology stack fingerprinting
- Vulnerability detection and classification
- Comprehensive reporting
- Real-time scan status monitoring

### 4. SCA (Software Composition Analysis)
**Location**: `Docker/SCA/`

**Features**:
- **Dependency Scanning**: OWASP Dependency Check integration
- **CVE Database**: NVD API integration for vulnerability data
- **License Analysis**: Open source license compliance checking
- **Risk Assessment**: Automated vulnerability scoring
- **Report Generation**: Detailed dependency security reports

**Supported Formats**:
- Maven projects (pom.xml)
- Gradle projects (build.gradle)
- NPM packages (package.json)
- Python requirements (requirements.txt)

## 🔍 Security Analysis Modules

### SAST (Static Application Security Testing)
**Location**: `Docker/Jovian-Project-Backend-OpenRouter/SAST/`

#### Core Components:

1. **Code Analyzer** (`code_analyzer.py`):
   - Multi-language support (Python, JavaScript, Java, C#, etc.)
   - AI-powered vulnerability detection
   - Attack chain analysis
   - Severity classification (Critical, High, Medium, Low, Informational)

2. **AI Client** (`ai_client.py`):
   - Integration with OpenAI and Ollama models
   - Intelligent code pattern recognition
   - Context-aware vulnerability analysis
   - Natural language vulnerability descriptions

3. **Code Parser** (`code_parser.py`):
   - AST-based code analysis
   - File type detection
   - Code structure extraction
   - Dependency mapping

4. **File Handler** (`file_handler.py`):
   - Multi-format file processing
   - Archive extraction (ZIP, TAR, etc.)
   - Git repository cloning
   - File filtering and preprocessing

#### Vulnerability Types Detected:
- SQL Injection
- Cross-Site Scripting (XSS)
- Cross-Site Request Forgery (CSRF)
- Insecure Direct Object References
- Security Misconfiguration
- Sensitive Data Exposure
- Broken Authentication
- Insufficient Logging & Monitoring
- Using Components with Known Vulnerabilities
- Unvalidated Redirects and Forwards

### Threat Modeling
**Location**: `Docker/Jovian-Project-Backend-OpenRouter/threatmodling/`

#### STRIDE Methodology Implementation:
- **Spoofing**: Identity verification threats
- **Tampering**: Data integrity threats
- **Repudiation**: Non-repudiation threats
- **Information Disclosure**: Confidentiality threats
- **Denial of Service**: Availability threats
- **Elevation of Privilege**: Authorization threats

#### Features:
- Automated threat identification
- Visual diagram generation (PlantUML)
- Risk assessment and prioritization
- Mitigation strategy recommendations
- Compliance mapping (OWASP Top 10, NIST)

### YAML Generation & Processing
**Location**: `Docker/Jovian-Project-Backend-OpenRouter/yamlgeneration/`

**Components**:
- **Content Processor**: Extracts and processes file content
- **Structure Generator**: Creates hierarchical project structure
- **YAML Generator**: Converts analysis to YAML format
- **YAML Validator**: Ensures output compliance

## 💻 Technology Stack

### Backend Technologies
- **Framework**: Flask 3.1.1
- **Database ODM**: MongoEngine
- **Authentication**: JWT (PyJWT 2.10.1)
- **API Documentation**: OpenAPI/Swagger
- **AI Integration**: OpenAI API, Ollama
- **Security**: bcrypt for password hashing
- **Logging**: Python logging with rotating file handlers

### Frontend Technologies
- **Framework**: Angular 19.2.0
- **UI Library**: Angular Material
- **Styling**: TailwindCSS 4.1.7
- **Charts**: Chart.js 4.5.0
- **HTTP Client**: Angular HttpClient
- **State Management**: RxJS Observables

### Database
- **Primary Database**: MongoDB 6
- **Administration**: Mongo Express
- **Connection**: MongoEngine ODM
- **Indexing**: Optimized queries for large datasets

### DevOps & Infrastructure
- **Containerization**: Docker & Docker Compose
- **Orchestration**: Docker Compose with custom networks
- **Environment Management**: Environment variables and .env files
- **Logging**: Centralized logging with volume mounting
- **Networking**: Custom bridge network for service communication

### Security Analysis Tools
- **SAST**: Custom AI-powered analyzer
- **DAST**: OWASP ZAP, Nuclei, FFuF, Katana
- **SCA**: OWASP Dependency Check
- **Threat Modeling**: Custom STRIDE implementation

## 🚀 Installation & Setup

### Prerequisites
- Docker Engine 20.0+
- Docker Compose 2.0+
- Git
- 8GB+ RAM recommended
- 20GB+ disk space

### Quick Start

1. **Clone the Repository**:
```bash
git clone <repository-url>
cd "Jovian Project"
```

2. **Environment Configuration**:
```bash
# Create environment files
cd Docker
cp .env.example .env
cp NewDAST/.env.example NewDAST/.env
```

3. **Configure Environment Variables**:
```env
# .env file
MONGODB_URI=mongodb://mongo:27017/Jovian
JWT_SECRET_KEY=your-secret-key-here
OPENAI_API_KEY=your-openai-api-key
NVD_API_KEY=your-nvd-api-key

# Timezone
TZ=Asia/Kolkata
```

4. **Start Services**:
```bash
docker-compose up -d
```

5. **Verify Installation**:
```bash
# Check service status
docker-compose ps

# View logs
docker-compose logs -f
```

### Service URLs
- **Frontend**: http://localhost:4200
- **Backend API**: http://localhost:5166
- **DAST Service**: http://localhost:8000
- **SCA Service**: http://localhost:9000
- **MongoDB Admin**: http://localhost:8081

### Development Setup

1. **Frontend Development**:
```bash
cd Docker/Jovian-Project-Frontend
npm install
npm start
```

2. **Backend Development**:
```bash
cd Docker/Jovian-Project-Backend-OpenRouter
pip install -r requirements.txt
python app.py
```

## 📚 API Documentation

### Authentication Endpoints

#### POST /api/auth/login
**Description**: User authentication
```json
{
  "username": "user@example.com",
  "password": "password123"
}
```

**Response**:
```json
{
  "token": "jwt-token-here",
  "user": {
    "id": "user-id",
    "username": "user@example.com"
  }
}
```

### SAST Endpoints

#### GET /api/sast/by-info/{info_id}
**Description**: Retrieve SAST analysis results
**Response**:
```json
{
  "info_id": "project-id",
  "reports": [
    {
      "vulnerabilities": [
        {
          "id": "vuln-id",
          "type": "SQL_INJECTION",
          "severity": "HIGH",
          "location": {
            "file": "app.py",
            "line": 45
          },
          "description": "SQL injection vulnerability detected"
        }
      ]
    }
  ]
}
```

#### PATCH /api/sast/update/comment/{info_id}
**Description**: Update vulnerability comments
```json
{
  "vulnerability_id": "vuln-id",
  "comment": "False positive - input sanitized",
  "review_status": "reviewed"
}
```

### Threat Modeling Endpoints

#### GET /api/Threats/{info_id}/{threat_name}
**Description**: Retrieve specific threat information
**Response**:
```json
{
  "name": "threat-name",
  "type": "SPOOFING",
  "risk": "HIGH",
  "description": "Threat description",
  "mitigation": "Recommended mitigation steps"
}
```

#### GET /api/Threat-diagram/{info_id}
**Description**: Retrieve threat modeling diagrams
**Response**:
```json
{
  "sequence_diagram": "base64-encoded-image",
  "flow_diagram": "base64-encoded-image"
}
```

### DAST Endpoints

#### POST /scan/start
**Description**: Initiate DAST scan
```json
{
  "target": "https://example.com",
  "scan_type": "comprehensive",
  "info_id": "project-id"
}
```

#### GET /scan/status/{scan_id}
**Description**: Check scan status
**Response**:
```json
{
  "scan_id": "scan-id",
  "status": "running",
  "progress": 75,
  "vulnerabilities_found": 12
}
```

### SCA Endpoints

#### POST /analyze
**Description**: Analyze dependencies for vulnerabilities
```json
{
  "file_type": "requirements.txt",
  "info_id": "project-id"
}
```

**Response**:
```json
{
  "scan_id": "sca-scan-id",
  "dependencies": [
    {
      "name": "requests",
      "version": "2.25.1",
      "vulnerabilities": [
        {
          "cve": "CVE-2021-33503",
          "severity": "MEDIUM",
          "description": "Vulnerability description"
        }
      ]
    }
  ]
}
```

## 🛠️ Development Guide

### Code Structure

```
Docker/
├── docker-compose.yml              # Container orchestration
├── Jovian-Project-Backend-OpenRouter/
│   ├── app.py                     # Flask application entry point
│   ├── mongomodels.py             # Database models
│   ├── requirements.txt           # Python dependencies
│   ├── routes/                    # API route handlers
│   │   ├── auth.py               # Authentication routes
│   │   ├── info.py               # Project info routes
│   │   ├── threat.py             # Threat modeling routes
│   │   ├── sast.py               # SAST analysis routes
│   │   └── pipeline.py           # Analysis pipeline routes
│   ├── SAST/                     # Static analysis engine
│   │   ├── code_analyzer.py      # Main analysis logic
│   │   ├── ai_client.py          # AI integration
│   │   ├── code_parser.py        # Code parsing utilities
│   │   └── file_handler.py       # File processing
│   ├── services/                 # Business logic services
│   ├── threatmodling/            # Threat modeling engine
│   ├── utils/                    # Utility functions
│   └── yamlgeneration/           # YAML processing
├── Jovian-Project-Frontend/
│   ├── src/                      # Angular source code
│   │   ├── app/                  # Application components
│   │   └── environments/         # Environment configurations
│   ├── angular.json              # Angular configuration
│   └── package.json              # Node.js dependencies
├── NewDAST/                      # DAST scanning service
│   ├── app/main.py               # FastAPI application
│   ├── dast.sh                   # Scanning orchestration script
│   └── scan/                     # Individual scan tools
└── SCA/                          # Software composition analysis
    ├── app.py                    # FastAPI application
    └── utils/                    # SCA utilities
```

### Adding New Features

#### 1. Backend Feature Development

**Step 1**: Create route handler
```python
# routes/new_feature.py
from flask import Blueprint, request, jsonify
from utils.auth import jwt_required

new_feature_bp = Blueprint('new_feature', __name__, url_prefix='/api')

@new_feature_bp.route('/new-endpoint', methods=['POST'])
@jwt_required
def handle_new_feature():
    # Implementation
    pass
```

**Step 2**: Register blueprint
```python
# app.py
from routes.new_feature import new_feature_bp
app.register_blueprint(new_feature_bp)
```

#### 2. Frontend Component Development

**Step 1**: Generate component
```bash
ng generate component new-feature
```

**Step 2**: Create service
```typescript
// services/new-feature.service.ts
import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';

@Injectable({
  providedIn: 'root'
})
export class NewFeatureService {
  constructor(private http: HttpClient) {}
  
  getFeatureData() {
    return this.http.get('/api/new-endpoint');
  }
}
```

### Testing Guidelines

#### Unit Testing
```python
# tests/test_sast.py
import unittest
from SAST.code_analyzer import CodeAnalyzer

class TestSASTAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = CodeAnalyzer()
    
    def test_sql_injection_detection(self):
        code = "query = 'SELECT * FROM users WHERE id = ' + user_input"
        result = self.analyzer.analyze_code(code)
        self.assertTrue(any(v.type == 'SQL_INJECTION' for v in result.vulnerabilities))
```

#### Integration Testing
```python
# tests/test_api.py
import unittest
from app import app

class TestAPI(unittest.TestCase):
    def setUp(self):
        self.app = app.test_client()
    
    def test_sast_endpoint(self):
        response = self.app.get('/api/sast/by-info/test-id')
        self.assertEqual(response.status_code, 200)
```

## 🗄️ Database Schema

### Core Collections

#### Info Collection
```javascript
{
  _id: ObjectId,
  name: String,
  description: String,
  created_at: Date,
  updated_at: Date,
  status: String, // active, archived
  user_id: ObjectId,
  project_type: String,
  scan_configurations: {
    sast_enabled: Boolean,
    dast_enabled: Boolean,
    sca_enabled: Boolean,
    threat_modeling_enabled: Boolean
  }
}
```

#### SAST Report Collection
```javascript
{
  _id: ObjectId,
  info_id: String,
  scan_id: String,
  created_at: Date,
  reports: [
    {
      file_path: String,
      vulnerabilities: [
        {
          id: String,
          type: String, // SQL_INJECTION, XSS, etc.
          severity: String, // CRITICAL, HIGH, MEDIUM, LOW
          location: {
            file: String,
            line: Number,
            column: Number
          },
          description: String,
          recommendation: String,
          confidence: Number,
          comment: String,
          review_status: String,
          ai_analysis: String
        }
      ]
    }
  ],
  summary: {
    total_vulnerabilities: Number,
    by_severity: {
      critical: Number,
      high: Number,
      medium: Number,
      low: Number
    },
    by_type: Object
  }
}
```

#### Threat Report Collection
```javascript
{
  _id: ObjectId,
  info_id: ObjectId,
  created_at: Date,
  threats: [
    {
      scan_id: String,
      name: String,
      type: String, // SPOOFING, TAMPERING, etc.
      risk: String, // HIGH, MEDIUM, LOW
      status: String, // open, mitigated, false_positive
      description: String,
      impact: String,
      likelihood: String,
      mitigation: String,
      comment: String
    }
  ],
  sequence_diagram: Binary,
  flow_diagram: Binary,
  analysis_metadata: Object
}
```

#### SCA Result Collection
```javascript
{
  _id: ObjectId,
  info_id: String,
  scan_id: String,
  created_at: Date,
  dependencies: [
    {
      name: String,
      version: String,
      type: String, // npm, pip, maven
      vulnerabilities: [
        {
          cve: String,
          severity: String,
          score: Number,
          description: String,
          published_date: Date,
          references: [String]
        }
      ],
      licenses: [String],
      outdated: Boolean
    }
  ],
  summary: {
    total_dependencies: Number,
    vulnerable_dependencies: Number,
    total_vulnerabilities: Number,
    highest_severity: String
  }
}
```

### Indexes for Performance
```javascript
// Compound indexes for efficient queries
db.sast_report.createIndex({"info_id": 1, "created_at": -1})
db.threat_report.createIndex({"info_id": 1})
db.sca_result.createIndex({"info_id": 1, "scan_id": 1})
db.info.createIndex({"user_id": 1, "status": 1})
```

## 🔒 Security Features

### Authentication & Authorization
- **JWT-based Authentication**: Stateless token-based authentication
- **Role-based Access Control**: Different permission levels for users
- **Session Management**: Secure token handling and expiration
- **Password Security**: bcrypt hashing with salt rounds

### Data Protection
- **Input Validation**: Comprehensive input sanitization
- **SQL Injection Prevention**: Parameterized queries and ORM usage
- **XSS Protection**: Content Security Policy and output encoding
- **CSRF Protection**: Token-based CSRF prevention

### Infrastructure Security
- **Container Isolation**: Docker container security
- **Network Segmentation**: Custom Docker networks
- **Secrets Management**: Environment variable-based configuration
- **Logging & Monitoring**: Comprehensive audit trails

### Vulnerability Management
- **Automated Scanning**: Regular dependency and code scanning
- **Risk Assessment**: CVSS-based vulnerability scoring
- **Remediation Guidance**: Actionable fix recommendations
- **Compliance Reporting**: Alignment with security standards

## 📊 Monitoring & Logging

### Application Logging
```python
# Logging configuration
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs/application.log'),
        logging.StreamHandler()
    ]
)
```

### Log Types
- **Application Logs**: Flask application events
- **Security Logs**: Authentication and authorization events
- **Error Logs**: Exception tracking and debugging
- **Performance Logs**: Response times and resource usage
- **Audit Logs**: User actions and data modifications

### Monitoring Metrics
- **Response Times**: API endpoint performance
- **Error Rates**: HTTP error status tracking
- **Resource Usage**: CPU, memory, and storage utilization
- **Scan Statistics**: Analysis completion rates and findings
- **User Activity**: Login patterns and feature usage

### Log Aggregation
```yaml
# Docker Compose logging configuration
services:
  backend:
    logging:
      driver: "json-file"
      options:
        max-size: "10m"
        max-file: "3"
```

## 🔮 Future Enhancements

### Planned Features

#### 1. Advanced AI Integration
- **Machine Learning Models**: Custom vulnerability detection models
- **Natural Language Processing**: Enhanced code comment analysis
- **Behavioral Analysis**: Runtime application behavior monitoring
- **Predictive Analytics**: Vulnerability trend forecasting

#### 2. Extended Platform Support
- **Additional Languages**: Go, Rust, Kotlin, Swift support
- **Cloud Integrations**: AWS, Azure, GCP native integrations
- **CI/CD Pipelines**: Jenkins, GitLab CI, GitHub Actions plugins
- **IDE Extensions**: VS Code, IntelliJ IDEA integrations

#### 3. Enhanced Reporting
- **Interactive Dashboards**: Real-time vulnerability metrics
- **Executive Summaries**: Business-focused security reports
- **Compliance Reports**: SOC 2, PCI DSS, HIPAA compliance
- **Trend Analysis**: Historical vulnerability tracking

#### 4. Performance Optimization
- **Distributed Scanning**: Multi-node analysis capabilities
- **Caching Layer**: Redis-based result caching
- **Asynchronous Processing**: Celery-based task queuing
- **Load Balancing**: High-availability deployment options

#### 5. Security Enhancements
- **Multi-factor Authentication**: TOTP and hardware key support
- **Single Sign-On**: SAML and OAuth2 integration
- **Audit Trails**: Comprehensive user activity logging
- **Data Encryption**: End-to-end encryption for sensitive data

### Roadmap Timeline

#### Q1 2025
- Enhanced AI vulnerability detection
- Extended language support (Go, Rust)
- Performance optimization Phase 1

#### Q2 2025
- Cloud platform integrations
- Advanced reporting features
- Multi-factor authentication

#### Q3 2025
- CI/CD pipeline integrations
- Distributed scanning architecture
- Mobile application security testing

#### Q4 2025
- Machine learning model improvements
- Enterprise SSO integration
- Compliance automation

## 🤝 Contributing

### Development Workflow
1. Fork the repository
2. Create feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open Pull Request

### Code Standards
- **Python**: PEP 8 compliance
- **TypeScript**: ESLint configuration
- **Documentation**: Comprehensive inline comments
- **Testing**: Minimum 80% code coverage

### Issue Reporting
- Use GitHub Issues for bug reports
- Include detailed reproduction steps
- Provide environment information
- Attach relevant log files

## 📄 License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

## 📞 Support

For support and questions:
- **Documentation**: Check this comprehensive guide
- **Issues**: GitHub Issues for bug reports
- **Discussions**: GitHub Discussions for general questions
- **Email**: Contact the development team

---

**Last Updated**: October 17, 2025
**Version**: 1.0.0
**Maintainers**: Jovian Project Development Team
