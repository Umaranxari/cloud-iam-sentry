# Cloud-IAM-Sentry

**A static analysis tool for auditing AWS IAM policies.**

## Why I Built This
Cloud misconfigurations are the #1 cause of data breaches. While studying for my AWS Security specialty, I realized that many "default" policies provided by vendors are overly permissive. I wrote this script to automatically flag the most common sins: `Action:*` and privilege escalation vectors.

## Logic
The script parses standard AWS IAM JSON documents and checks for:
1.  **Administrative Access**: `Action: *` combined with `Resource: *`.
2.  **PrivEsc Vectors**: `iam:CreateUser` or `iam:PutUserPolicy` on all resources.

## Usage

```bash
# Audit a policy file
python3 auditor.py bad_policy.json
```

## Example Output
```text
[*] Auditing Policy: bad_policy.json

--- Statement 1 Issues ---
[CRITICAL] Statement allows FULL ADMINISTRATOR access (Action: * and Resource: *)

[-] Audit Failed. Found 1 security risks.
```
