"""
CodeAlpha Internship — Task 2: Detecting Data Leaks Using SQL Injection
Lambda Function: security_handler.py

Double-Layer Security Protocol:
  Layer 1 — Capability code validation + SQL injection pattern detection
  Layer 2 — AES-256 encryption via AWS KMS before storing sensitive data

Endpoint : POST /secure-users
Headers  : X-Capability-Code: <secret>
Body     : { "username": "...", "email": "...", "password": "..." }
"""

import json
import boto3
import hashlib
import base64
import re
import os
import logging
from datetime import datetime, timezone

# ── Logging ───────────────────────────────────────────────────────────────────
logger = logging.getLogger()
logger.setLevel(logging.INFO)

# ── AWS Clients ───────────────────────────────────────────────────────────────
dynamodb = boto3.resource("dynamodb", region_name="ap-south-1")
kms      = boto3.client("kms",        region_name="ap-south-1")
sns      = boto3.client("sns",        region_name="ap-south-1")
s3       = boto3.client("s3",         region_name="ap-south-1")

# ── Environment Variables ─────────────────────────────────────────────────────
TABLE_NAME      = os.environ.get("DYNAMODB_TABLE",  "SecureUsers")
KMS_KEY_ID      = os.environ.get("KMS_KEY_ID",      "")
SNS_TOPIC_ARN   = os.environ.get("SNS_TOPIC_ARN",   "")
CAPABILITY_CODE = os.environ.get("CAPABILITY_CODE", "CodeAlpha@2024#Secure")
BUCKET_NAME     = os.environ.get("S3_BUCKET",       "codealpha-dedup-raw-logs")

table = dynamodb.Table(TABLE_NAME)

# ── SQL Injection Patterns (20+ attack signatures) ────────────────────────────
SQL_INJECTION_PATTERNS = [
    r"(\bUNION\b.{0,30}\bSELECT\b)",          # UNION SELECT
    r"(\bSELECT\b.{0,30}\bFROM\b)",            # SELECT FROM
    r"(\bDROP\b.{0,10}\bTABLE\b)",             # DROP TABLE
    r"(\bINSERT\b.{0,10}\bINTO\b)",            # INSERT INTO
    r"(\bDELETE\b.{0,10}\bFROM\b)",            # DELETE FROM
    r"(\bUPDATE\b.{0,20}\bSET\b)",             # UPDATE SET
    r"(\bOR\b\s+[\'\"]?\d+[\'\"]?\s*=\s*[\'\"]?\d+[\'\"]?)",   # OR 1=1
    r"(\bAND\b\s+[\'\"]?\d+[\'\"]?\s*=\s*[\'\"]?\d+[\'\"]?)",  # AND 1=1
    r"(--\s)",                                  # SQL comment --
    r"(;\s*DROP)",                              # ; DROP
    r"(;\s*DELETE)",                            # ; DELETE
    r"(/\*[\s\S]*?\*/)",                        # /* comment */
    r"(\bEXEC\s*\()",                           # EXEC(
    r"(\bEXECUTE\s*\()",                        # EXECUTE(
    r"(\bXP_CMDSHELL\b)",                       # xp_cmdshell
    r"(\bWAITFOR\b.{0,10}\bDELAY\b)",          # WAITFOR DELAY
    r"(\bCAST\s*\()",                           # CAST(
    r"(\bCONVERT\s*\()",                        # CONVERT(
    r"(0x[0-9a-fA-F]{2,})",                     # Hex encoding
    r"(\bINFORMATION_SCHEMA\b)",                # Information schema
    r"(\bSYSOBJECTS\b|\bSYSCOLUMNS\b)",        # System tables
    r"(CHAR\s*\(\s*\d+\s*\))",                  # CHAR(n) encoding
    r"('[\s]*OR[\s]*'[\w]+'[\s]*='[\w]+')",     # 'OR'a'='a
    r"([\'\"][\s]*;[\s]*--)",                   # '; --
]


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _build_response(status_code: int, body: dict) -> dict:
    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json",
            "X-Security-Layer": "CodeAlpha-Double-Protection",
        },
        "body": json.dumps(body),
    }


def _validate_capability_code(headers: dict) -> bool:
    """Check X-Capability-Code header for access control."""
    code = (
        headers.get("x-capability-code") or
        headers.get("X-Capability-Code") or ""
    )
    return code.strip() == CAPABILITY_CODE


def _detect_sql_injection(value: str):
    """Scan a single string for SQL injection patterns."""
    if not isinstance(value, str):
        return False, None
    for pattern in SQL_INJECTION_PATTERNS:
        if re.search(pattern, value, re.IGNORECASE):
            return True, pattern
    return False, None


def _scan_all_fields(data: dict):
    """Scan every field in the request body."""
    for field, value in data.items():
        detected, pattern = _detect_sql_injection(str(value))
        if detected:
            return True, field, pattern
    return False, None, None


def _encrypt_aes256(plaintext: str) -> str:
    """Encrypt plaintext using AWS KMS (AES-256 under the hood)."""
    response = kms.encrypt(
        KeyId=KMS_KEY_ID,
        Plaintext=plaintext.encode("utf-8"),
    )
    return base64.b64encode(response["CiphertextBlob"]).decode("utf-8")


def _send_attack_alert(body: dict, field: str, pattern: str, source_ip: str) -> None:
    """Send SNS alert when SQL injection attack is detected."""
    if not SNS_TOPIC_ARN:
        return
    try:
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject="🚨 SQL Injection Attempt Blocked — CodeAlpha",
            Message=(
                f"SQL Injection attack detected & blocked!\n"
                f"Time      : {datetime.now(timezone.utc).isoformat()}\n"
                f"Source IP : {source_ip}\n"
                f"Field     : {field}\n"
                f"Pattern   : {pattern}\n"
                f"Username  : {body.get('username', 'unknown')}\n"
                f"Payload   : {str(body)[:300]}\n"
            ),
        )
        logger.info("SNS attack alert sent for field: %s", field)
    except Exception as exc:
        logger.warning("SNS alert failed (non-fatal): %s", exc)


def _log_attack_to_s3(body: dict, field: str, pattern: str, source_ip: str) -> None:
    """Log attack details to S3 for audit trail."""
    try:
        timestamp = datetime.now(timezone.utc).isoformat()
        key = f"security/sql-injection/{timestamp}.json"
        s3.put_object(
            Bucket=BUCKET_NAME,
            Key=key,
            Body=json.dumps({
                "timestamp":  timestamp,
                "source_ip":  source_ip,
                "field":      field,
                "pattern":    pattern,
                "username":   body.get("username", "unknown"),
                "raw_input":  str(body)[:500],
            }),
            ContentType="application/json",
        )
    except Exception as exc:
        logger.warning("S3 attack log failed (non-fatal): %s", exc)


# ─────────────────────────────────────────────────────────────────────────────
# Main Handler
# ─────────────────────────────────────────────────────────────────────────────

def lambda_handler(event, context):
    logger.info("Incoming request: %s", json.dumps(event))

    headers   = event.get("headers") or {}
    source_ip = (event.get("requestContext") or {}).get("http", {}).get("sourceIp", "unknown")

    # ── Layer 1a: Capability Code Validation ──────────────────────────────────
    if not _validate_capability_code(headers):
        logger.warning("Unauthorized access attempt from %s", source_ip)
        return _build_response(401, {
            "error":   "Unauthorized",
            "message": "Missing or invalid X-Capability-Code header. Access denied.",
        })

    # ── Parse Body ────────────────────────────────────────────────────────────
    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _build_response(400, {"error": "Request body must be valid JSON"})

    # ── Validate Required Fields ──────────────────────────────────────────────
    missing = [f for f in ["username", "email", "password"] if not body.get(f, "").strip()]
    if missing:
        return _build_response(400, {
            "error":   "Validation failed",
            "missing": missing,
        })

    # ── Layer 1b: SQL Injection Detection ─────────────────────────────────────
    attack_found, attack_field, attack_pattern = _scan_all_fields(body)
    if attack_found:
        logger.warning("SQL Injection BLOCKED — field: %s | pattern: %s", attack_field, attack_pattern)
        _log_attack_to_s3(body, attack_field, attack_pattern, source_ip)
        _send_attack_alert(body, attack_field, attack_pattern, source_ip)
        return _build_response(403, {
            "error":    "Access Denied — SQL Injection Detected",
            "message":  "Malicious input blocked. Incident logged and reported.",
            "field":    attack_field,
            "security": "Layer 1 protection activated",
        })

    # ── Layer 2: AES-256 Encryption via AWS KMS ───────────────────────────────
    try:
        encrypted_email    = _encrypt_aes256(body["email"].strip())
        encrypted_password = _encrypt_aes256(body["password"])
    except Exception as exc:
        logger.error("KMS encryption error: %s", exc)
        return _build_response(500, {
            "error":  "Encryption failed",
            "detail": str(exc),
        })

    # ── Duplicate Username Check ──────────────────────────────────────────────
    username_hash = hashlib.sha256(body["username"].strip().lower().encode()).hexdigest()
    existing = table.get_item(Key={"user_id": username_hash}).get("Item")
    if existing:
        return _build_response(409, {
            "error":    "Username already registered",
            "username": body["username"],
        })

    # ── Store Encrypted Record in DynamoDB ────────────────────────────────────
    timestamp = datetime.now(timezone.utc).isoformat()
    item = {
        "user_id":            username_hash,
        "username":           body["username"].strip(),
        "email_encrypted":    encrypted_email,       # AES-256 encrypted
        "password_encrypted": encrypted_password,    # AES-256 encrypted
        "createdAt":          timestamp,
        "source_ip":          source_ip,
    }
    table.put_item(Item=item)
    logger.info("Secure user registered: %s", body["username"])

    return _build_response(201, {
        "message":  "User registered securely",
        "username": body["username"],
        "security": {
            "layer_1": "SQL injection scan — PASSED",
            "layer_2": "AES-256 encryption via AWS KMS — APPLIED",
            "capability_code": "VALIDATED",
            "data_stored": "Encrypted only — plaintext never persisted",
        },
        "createdAt": timestamp,
    })