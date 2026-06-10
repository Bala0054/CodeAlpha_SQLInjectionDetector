"""
CodeAlpha Internship — Task 2: Detecting Data Leaks Using SQL Injection
Lambda Function: decrypt_handler.py

Purpose  : Retrieve and decrypt user data stored in DynamoDB.
           Demonstrates that only authorized users with the correct
           capability code can access decrypted sensitive data.

Endpoint : GET /secure-users/{username}
Headers  : X-Capability-Code: <secret>
"""

import json
import boto3
import hashlib
import base64
import os
import logging

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# ── AWS Clients ───────────────────────────────────────────────────────────────
dynamodb = boto3.resource("dynamodb", region_name="ap-south-1")
kms      = boto3.client("kms",        region_name="ap-south-1")

# ── Environment Variables ─────────────────────────────────────────────────────
TABLE_NAME      = os.environ.get("DYNAMODB_TABLE",  "SecureUsers")
CAPABILITY_CODE = os.environ.get("CAPABILITY_CODE", "CodeAlpha@2024#Secure")

table = dynamodb.Table(TABLE_NAME)


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _build_response(status_code: int, body: dict) -> dict:
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(body),
    }


def _validate_capability_code(headers: dict) -> bool:
    code = (
        headers.get("x-capability-code") or
        headers.get("X-Capability-Code") or ""
    )
    return code.strip() == CAPABILITY_CODE


def _decrypt_aes256(ciphertext_b64: str) -> str:
    """Decrypt KMS AES-256 encrypted data."""
    ciphertext = base64.b64decode(ciphertext_b64)
    response   = kms.decrypt(CiphertextBlob=ciphertext)
    return response["Plaintext"].decode("utf-8")


# ─────────────────────────────────────────────────────────────────────────────
# Main Handler
# ─────────────────────────────────────────────────────────────────────────────

def lambda_handler(event, context):
    logger.info("Decrypt request: %s", json.dumps(event))

    headers = event.get("headers") or {}

    # ── Capability Code Check ─────────────────────────────────────────────────
    if not _validate_capability_code(headers):
        return _build_response(401, {
            "error": "Unauthorized — invalid or missing X-Capability-Code",
        })

    # ── Get Username from Path ────────────────────────────────────────────────
    path_params = event.get("pathParameters") or {}
    username    = path_params.get("username", "").strip()
    if not username:
        return _build_response(400, {"error": "Username required in URL path"})

    # ── Fetch from DynamoDB ───────────────────────────────────────────────────
    username_hash = hashlib.sha256(username.lower().encode()).hexdigest()
    result = table.get_item(Key={"user_id": username_hash})
    item   = result.get("Item")

    if not item:
        return _build_response(404, {
            "error":    "User not found",
            "username": username,
        })

    # ── Decrypt Sensitive Fields via KMS ─────────────────────────────────────
    try:
        decrypted_email    = _decrypt_aes256(item["email_encrypted"])
        decrypted_password = _decrypt_aes256(item["password_encrypted"])
    except Exception as exc:
        logger.error("KMS decryption failed: %s", exc)
        return _build_response(500, {"error": "Decryption failed", "detail": str(exc)})

    logger.info("Data decrypted successfully for: %s", username)

    return _build_response(200, {
        "username":  item["username"],
        "email":     decrypted_email,
        "password":  decrypted_password,
        "createdAt": item["createdAt"],
        "security":  "Data decrypted via AES-256 AWS KMS",
    })