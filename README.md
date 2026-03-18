## Description

This project is an enterprise-grade "Serverless Cloud Honeypot" designed to act as an active defense mechanism within an AWS environment. By utilizing AWS API Gateway and AWS Lambda, this tool deploys a low-interaction, zero-maintenance decoy endpoint that mimics a standard, potentially vulnerable corporate API.

When malicious actors or automated botnets scan your public-facing cloud infrastructure and attempt to interact with this decoy endpoint, the serverless "Engine" silently captures their telemetry. It instantly writes this threat intelligence to AWS CloudWatch using Structured JSON format (optimized for CloudWatch Insights querying) while returning a highly believable error message to stall the attacker.

## A Note on My Learning Process 

This project completes my transition into full-spectrum Cloud Security Architecture, directly addressing the defensive engineering concepts required for the AWS SCS-C03 (Security Specialty) and SAA-C03 (Solutions Architect) certifications.

The "Engineering" challenge here was ensuring the honeypot acts exactly like a production system without introducing new vulnerabilities into the environment (e.g., logging sensitive headers or succumbing to log-spam).

The method implemented here incorporates strict SOC (Security Operations Center) best practices:
1. **IP Spoofing Protection:** Parses `X-Forwarded-For` headers to identify the true attacker IP behind proxies.
2. **Data Sanitization:** Actively strips `Authorization` and `Cookie` headers before logging to prevent accidental credential leakage in CloudWatch.
3. **Payload Truncation:** Caps request body logging at 2000 characters to prevent memory exhaustion and "Billing DDoS" via log spam.
4. **Dynamic Cyber Deception:** Replaces overly obvious "honeypot-like" responses with realistic, protocol-accurate HTTP Status Codes (e.g., 404 for missing GET routes, 403 for malformed POST requests) and forged technology headers (`Server: nginx`, `X-Powered-By: Express`).

## Core Features

* **Serverless Architecture:** Utilizes AWS API Gateway as the public-facing trigger and AWS Lambda as the backend compute engine. Zero server maintenance, zero OS patching, and virtually no cost.
* **Structured JSON Logging:** Outputs perfectly formatted JSON logs (`{"event_type": "HONEYPOT_ALERT", "threat_data": {...}}`) natively ready for SIEM ingestion or AWS CloudWatch Insights queries.
* **Deep Threat Telemetry Extraction:** Surgically extracts the attacker's true Source IP, exact User-Agent, and securely decodes Base64-encoded POST payloads.
* **DDoS & Rate Limiting Awareness:** Designed to be placed behind an API Gateway Usage Plan or AWS WAF to throttle extreme volumetric attacks, while the Lambda code itself truncates massive payloads to maintain high performance.

## Deployment Instructions

1.  **Create the Lambda Function:**
    * Go to the AWS Lambda Console.
    * Create a new Python 3.x function.
    * Paste the contents of `lambda_honeypot.py` into the code editor and Deploy.
2.  **Create the API Gateway (The Decoy URL):**
    * Go to the AWS API Gateway Console.
    * Create a deceptive route (e.g., `/api/v1/system/config`).
    * Set the integration type to **Lambda Proxy Integration** and link it to your function.
    * *Security Note:* Attach an API Gateway Usage Plan to restrict requests (e.g., 10 requests/second) to prevent billing exhaustion.
3.  **Monitor the Trap:**
    * Go to AWS CloudWatch Logs Insights and run queries like:
      `fields threat_data.threat_source_ip, threat_data.payload | filter event_type = "HONEYPOT_ALERT"`

## Example Captured Telemetry (CloudWatch Log)

```json
{
  "event_type": "HONEYPOT_ALERT",
  "threat_data": {
    "timestamp": "2023-10-27T14:32:10.123Z",
    "threat_source_ip": "198.51.100.45",
    "user_agent": "Mozilla/5.0 (compatible; Nmap Scripting Engine)",
    "target_path": "/api/v1/system/config",
    "http_method": "POST",
    "headers": {
      "Host": "api.fakecorp.com",
      "X-Forwarded-For": "198.51.100.45, 10.0.0.5"
    },
    "query_parameters": null,
    "payload": "DROP TABLE users; --"
  }
}
Disclaimer
⚠️ FOR DEFENSIVE USE ONLY. ⚠️

This tool is designed to be deployed on infrastructure you own and operate. Ensure you comply with all local laws and AWS Terms of Service regarding data logging and honeypot deployment.