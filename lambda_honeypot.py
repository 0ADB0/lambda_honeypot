import json
import logging
import base64
from datetime import datetime

# Configure the 'Radar' (CloudWatch Logger) for structured JSON logging
logger = logging.getLogger()
logger.setLevel(logging.INFO)

def lambda_handler(event, context):
    """
    The main 'Engine' for the Serverless Honeypot.
    Intercepts the API Gateway event, extracts attacker telemetry securely, and logs it.
    """
    try:
        request_context = event.get('requestContext', {})
        identity = request_context.get('identity', {})
        headers = event.get('headers', {}) or {}
        
        # Advanced IP Extraction (Defeating basic proxies)
        x_forwarded_for = headers.get('X-Forwarded-For') or headers.get('x-forwarded-for')
        if x_forwarded_for:
            attacker_ip = x_forwarded_for.split(',')[0].strip()
        else:
            attacker_ip = identity.get('sourceIp', 'UNKNOWN_IP')
            
        user_agent = identity.get('userAgent', 'UNKNOWN_AGENT')
        http_method = event.get('httpMethod', 'GET')
        path = event.get('path', '/UNKNOWN_PATH')
        query_params = event.get('queryStringParameters', {})

        # Data Sanitization (Preventing sensitive data leaks in our own logs)
        safe_headers = dict(headers)
        for sensitive_key in ['Authorization', 'authorization', 'Cookie', 'cookie']:
            safe_headers.pop(sensitive_key, None)

        # Payload Extraction & Truncation (Preventing Log Spam & Memory Exhaustion)
        body = event.get('body', '')
        if event.get('isBase64Encoded', False) and body:
            try:
                body = base64.b64decode(body).decode('utf-8')
            except Exception:
                body = "[Un-decodable Base64 Payload]"

        if body and len(body) > 2000:
            body = body[:2000] + "... [TRUNCATED FOR SAFETY]"

        # Compile the Incident Report
        incident_data = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "threat_source_ip": attacker_ip,
            "user_agent": user_agent,
            "target_path": path,
            "http_method": http_method,
            "headers": safe_headers,
            "query_parameters": query_params,
            "payload": body
        }

        # Trigger the Alarm (Structured JSON Logging for CloudWatch Insights)
        logger.warning(json.dumps({
            "event_type": "HONEYPOT_ALERT",
            "threat_data": incident_data
        }))

        # Realistic Cyber Deception (Dynamic HTTP Status Codes & Believable Errors)
        if http_method == 'GET':
            status_code = 404
            fake_response_body = {"error": "Not Found", "message": "The requested resource could not be found."}
        elif http_method in ['POST', 'PUT', 'PATCH']:
            status_code = 403
            fake_response_body = {"error": "Forbidden", "message": "Invalid request or malformed payload."}
        else:
            status_code = 500
            fake_response_body = {"error": "Internal Server Error", "message": "Unexpected server error occurred."}

        return {
            "statusCode": status_code,
            "headers": {
                "Content-Type": "application/json",
                "Server": "nginx/1.18.0 (Ubuntu)",
                "X-Powered-By": "Express"
            },
            "body": json.dumps(fake_response_body)
        }

    except Exception as e:
        logger.error(json.dumps({"event_type": "HONEYPOT_ENGINE_ERROR", "error": str(e)}))
        return {
            "statusCode": 400,
            "body": json.dumps({"error": "Bad Request"})
        }

# --- LOCAL TESTING BLOCK (Not needed in AWS) ---
if __name__ == "__main__":
    # Simulating an API Gateway Event triggered by a malicious POST request
    mock_event = {
        "requestContext": {
            "identity": {
                "sourceIp": "10.0.0.5",
                "userAgent": "curl/7.68.0"
            }
        },
        "headers": {
            "X-Forwarded-For": "198.51.100.45, 10.0.0.5",
            "Authorization": "Bearer super_secret_token_that_should_not_be_logged",
            "Host": "api.fakecorp.com"
        },
        "httpMethod": "POST",
        "path": "/api/v1/system/config",
        "body": "DROP TABLE users; --"
    }
    
    print("[*] Running local Honeypot Engine test...\n")
    response = lambda_handler(mock_event, {})
    print("\n[*] Deceptive Response sent to attacker:")
    print(json.dumps(response, indent=2))