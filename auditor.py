import json
import argparse
import sys

def analyze_statement(stmt, idx):
    issues = []
    
    effect = stmt.get('Effect', '')
    actions = stmt.get('Action', [])
    resource = stmt.get('Resource', [])
    
    # Normalize to list
    if isinstance(actions, str): actions = [actions]
    if isinstance(resource, str): resource = [resource]
    
    if effect == "Allow":
        # Check 1: Full Admin Access
        if '*' in actions and '*' in resource:
            issues.append({
                "severity": "CRITICAL",
                "msg": "Statement allows FULL ADMINISTRATOR access (Action: * and Resource: *)"
            })
            
        # Check 2: Privilege Escalation Actions
        risky_actions = ["iam:CreateUser", "iam:PutUserPolicy", "iam:AttachUserPolicy"]
        for action in actions:
            if action == "*" or action in risky_actions:
                 if "*" in resource:
                     issues.append({
                         "severity": "HIGH",
                         "msg": f"Risky permission '{action}' allowed on ALL resources."
                     })
    
    return issues

def main():
    parser = argparse.ArgumentParser(description="Cloud-IAM-Sentry: AWS Policy Security Auditor")
    parser.add_argument("policy", help="Path to IAM policy JSON file")
    args = parser.parse_args()

    try:
        with open(args.policy, 'r') as f:
            data = json.load(f)
            
        print(f"[*] Auditing Policy: {args.policy}\n")
        
        statements = data.get('Statement', [])
        if isinstance(statements, dict): statements = [statements]
        
        total_issues = 0
        
        for i, stmt in enumerate(statements):
            findings = analyze_statement(stmt, i)
            if findings:
                print(f"--- Statement {i+1} Issues ---")
                for issue in findings:
                    total_issues += 1
                    sev = issue['severity']
                    print(f"[{sev}] {issue['msg']}")
                print("")
        
        if total_issues == 0:
            print("[+] Policy looks clean. No high-risk patterns detected.")
        else:
            print(f"[-] Audit Failed. Found {total_issues} security risks.")
            sys.exit(1)

    except json.JSONDecodeError:
        print("[-] Error: Invalid JSON format.")
    except FileNotFoundError:
        print("[-] Error: File not found.")

if __name__ == "__main__":
    main()
