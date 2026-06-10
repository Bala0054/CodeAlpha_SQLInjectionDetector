\# 🔒 SQL Injection Detection \& Data Leak Prevention — CodeAlpha Internship Task 2



A serverless cloud security system built on \*\*AWS\*\* that protects user data against SQL injection attacks using a double-layer security protocol with AES-256 encryption.



\---



\## 🏗️ Architecture



```

Client / Postman

&#x20;     │

&#x20;     ▼

API Gateway

&#x20; POST /secure-users      ──► security\_handler Lambda

&#x20; GET  /secure-users/{u}  ──► decrypt\_handler Lambda

&#x20;     │

&#x20;     ▼

┌─────────────────────────────────┐

│  LAYER 1 — Access Control       │

│  ✓ Capability Code Validation   │

│  ✓ SQL Injection Pattern Scan   │

│    (20+ attack signatures)      │

└─────────────────────────────────┘

&#x20;     │ Attack detected?

&#x20;     ├── YES → 403 + SNS Alert + S3 Log

&#x20;     └── NO  ↓

┌─────────────────────────────────┐

│  LAYER 2 — Data Encryption      │

│  ✓ AES-256 via AWS KMS          │

│  ✓ Sensitive fields encrypted   │

│  ✓ Plaintext never stored       │

└─────────────────────────────────┘

&#x20;     │

&#x20;     ▼

DynamoDB (SecureUsers) — encrypted data only

```



\---



\## 🛡️ Double-Layer Security Protocol



| Layer | Mechanism | Protects Against |

|-------|-----------|-----------------|

| \*\*Layer 1a\*\* | Capability Code (`X-Capability-Code` header) | Unauthorized access |

| \*\*Layer 1b\*\* | SQL Injection pattern detection (20+ regex) | Injection attacks |

| \*\*Layer 2\*\* | AES-256 encryption via AWS KMS | Data leaks |



\---



\## ☁️ AWS Services Used



| Service | Purpose |

|---------|---------|

| \*\*API Gateway\*\* | HTTP endpoints — POST /secure-users, GET /secure-users/{username} |

| \*\*Lambda\*\* | Serverless security logic |

| \*\*DynamoDB\*\* | Encrypted data storage |

| \*\*AWS KMS\*\* | AES-256 encryption/decryption |

| \*\*SNS\*\* | Email alerts on attack detection |

| \*\*S3\*\* | Attack audit log storage |

| \*\*IAM\*\* | Role-based access control |



\---



\## 📁 Project Structure



```

CodeAlpha\_SQLInjectionDetector/

├── lambda/

│   ├── security\_handler.py   # Layer 1 + Layer 2 protection

│   └── decrypt\_handler.py    # Authorized data retrieval

├── infrastructure/

│   └── setup.sh              # AWS CLI deployment reference

├── sample\_data/

│   └── test\_payloads.json    # SQL injection test cases

└── README.md

```



\---



\## 🚀 Deployment



```bash

git clone https://github.com/Bala0054/CodeAlpha\_SQLInjectionDetector

cd CodeAlpha\_SQLInjectionDetector

```



Follow deployment steps:

1\. Create DynamoDB table `SecureUsers`

2\. Create AWS KMS key

3\. Deploy Lambda functions

4\. Create API Gateway routes



\---



\## 🧪 Testing



\### Register valid user ✅

```bash

curl -X POST https://<api-id>.execute-api.ap-south-1.amazonaws.com/prod/secure-users \\

&#x20; -H "Content-Type: application/json" \\

&#x20; -H "X-Capability-Code: CodeAlpha@2024#Secure" \\

&#x20; -d '{"username":"balamurugan","email":"bala@example.com","password":"SecurePass@123"}'

```

\*\*Response (201):\*\*

```json

{

&#x20; "message": "User registered securely",

&#x20; "security": {

&#x20;   "layer\_1": "SQL injection scan — PASSED",

&#x20;   "layer\_2": "AES-256 encryption via AWS KMS — APPLIED"

&#x20; }

}

```



\### SQL injection attack ❌

```bash

curl -X POST https://<api-id>.execute-api.ap-south-1.amazonaws.com/prod/secure-users \\

&#x20; -H "Content-Type: application/json" \\

&#x20; -H "X-Capability-Code: CodeAlpha@2024#Secure" \\

&#x20; -d '{"username":"admin'\\'' OR 1=1--","email":"hack@evil.com","password":"test"}'

```

\*\*Response (403):\*\*

```json

{

&#x20; "error": "Access Denied — SQL Injection Detected",

&#x20; "message": "Malicious input blocked. Incident logged and reported.",

&#x20; "field": "username"

}

```



\### Missing capability code ❌

```bash

curl -X POST https://<api-id>.execute-api.ap-south-1.amazonaws.com/prod/secure-users \\

&#x20; -H "Content-Type: application/json" \\

&#x20; -d '{"username":"test","email":"test@example.com","password":"pass"}'

```

\*\*Response (401):\*\*

```json

{

&#x20; "error": "Unauthorized",

&#x20; "message": "Missing or invalid X-Capability-Code header. Access denied."

}

```



\### Retrieve \& decrypt data ✅

```bash

curl -X GET https://<api-id>.execute-api.ap-south-1.amazonaws.com/prod/secure-users/balamurugan \\

&#x20; -H "X-Capability-Code: CodeAlpha@2024#Secure"

```



\---



\## 👤 Author



\*\*Balamurugan S\*\*  

B.E. Computer Science \& Engineering — PSN Engineering College, Tirunelveli  

\[GitHub](https://github.com/Bala0054) | \[LinkedIn](https://linkedin.com/in/bala-murugan-9b89912a2)



\---



\*Built as part of the CodeAlpha Cloud Computing Internship Program\*

