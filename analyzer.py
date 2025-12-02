import json
import argparse
import logging
import os
from typing import List, Dict, Any
from jinja2 import Environment, FileSystemLoader
from colorama import init, Fore, Style

init()

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class IAMPolicyAnalyzer:
    def __init__(self, policy_path: str):
        self.policy_path = policy_path
        self.policy = self.load_policy(policy_path)
        self.findings = []
        
    def load_policy(self, path: str) -> Dict[str, Any]:
        """Load JSON policy from file."""
        try:
            with open(path, 'r') as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Failed to load policy {path}: {e}")
            return {}

    def normalize_actions(self, actions: Any) -> List[str]:
        """Ensure actions are a list of strings."""
        if isinstance(actions, str):
            return [actions]
        return actions

    def analyze(self):
        """Run all security checks"""
        if not self.policy:
            return []
            
        logger.info(f"Analyzing policy: {self.policy_path}")
        self.check_wildcard_resources()
        self.check_privilege_escalation()
        self.check_mfa_enforcement()
        self.check_cross_account_access()
        self.check_s3_permissions()
        self.check_condition_keys()
        return self.rank_findings()
    
    def check_wildcard_resources(self):
        """Detect wildcard resources with sensitive actions."""
        for statement in self.policy.get('Statement', []):
            if statement.get('Effect') != 'Allow':
                continue
                
            actions = self.normalize_actions(statement.get('Action', []))
            resources = statement.get('Resource', [])
            
            # Check for full wildcard resource
            if resources == "*" or (isinstance(resources, list) and "*" in resources):
                for action in actions:
                    if action == "*" or action.startswith("iam:"):
                        self.findings.append({
                            'severity': 'HIGH',
                            'check': 'wildcard_resource',
                            'issue': f"Wildcard resource used with action {action}",
                            'impact': "Overly permissive access to all resources",
                            'resource': resources,
                            'action': action,
                            'recommendation': {
                                'fix': "Specify explicit resources (ARNs) instead of '*'",
                            }
                        })

    def has_sufficient_conditions(self, statement: Dict[str, Any]) -> bool:
        """Check if statement has sufficient conditions to mitigate risk."""
        # Simple check for existence of Condition block
        # In a real scenario, this would need to be more sophisticated
        return 'Condition' in statement and len(statement['Condition']) > 0

    def generate_secure_alternative(self, action: str) -> Dict[str, Any]:
        """Generate a secure example for a given action."""
        return {
            "fix": "Restrict resource to specific user ARNs and use conditions",
            "secure_policy": {
                "Effect": "Allow",
                "Action": action,
                "Resource": "arn:aws:iam::ACCOUNT_ID:resource/specific-resource",
                "Condition": {
                    "StringNotEquals": {
                        "aws:username": "${aws:username}"
                    }
                }
            }
        }

    def check_privilege_escalation(self):
        """Detect 15+ privilege escalation techniques"""
        escalation_vectors = {
            'iam:AttachUserPolicy': 'Can attach admin policies',
            'iam:CreateAccessKey': 'Can create keys for other users',
            'iam:CreateLoginProfile': 'Can create console access',
            'iam:UpdateAssumeRolePolicy': 'Can modify trust relationships',
            'iam:PutUserPolicy': 'Can inject inline policies',
            'iam:AddUserToGroup': 'Can add self to admin groups',
            'iam:CreatePolicyVersion': 'Can modify existing policies',
            'lambda:UpdateFunctionCode': 'Can modify Lambda with IAM role',
            'iam:PassRole': 'Can pass privileged roles to services',
            'ec2:RunInstances': 'Can launch EC2 with privileged role',
            'sts:AssumeRole': 'Can assume privileged roles',
            'iam:CreateUser': 'Can create backdoor users',
            'iam:DeleteUserPolicy': 'Can remove security controls',
            'iam:SetDefaultPolicyVersion': 'Can revert to insecure version',
            'dynamodb:PutItem': 'Can modify IAM backend tables'
        }
        
        for statement in self.policy.get('Statement', []):
            if statement.get('Effect') != 'Allow':
                continue

            actions = self.normalize_actions(statement.get('Action', []))
            resources = statement.get('Resource', [])
            
            for action in actions:
                if action in escalation_vectors or action == '*':
                    # Check if properly constrained
                    is_wildcard_resource = resources == '*' or (isinstance(resources, list) and '*' in resources)
                    
                    if is_wildcard_resource and not self.has_sufficient_conditions(statement):
                        self.findings.append({
                            'severity': 'CRITICAL',
                            'check': 'privilege_escalation',
                            'type': 'privilege_escalation',
                            'action': action,
                            'impact': escalation_vectors.get(action, 'Unrestricted access'),
                            'recommendation': self.generate_secure_alternative(action)
                        })

    def check_mfa_enforcement(self):
        """Check if sensitive actions require MFA."""
        sensitive_actions = [
            'iam:DeleteUser', 'iam:DeleteRole', 'iam:DeletePolicy', 
            's3:DeleteBucket', 'ec2:TerminateInstances'
        ]
        
        for statement in self.policy.get('Statement', []):
            if statement.get('Effect') != 'Allow':
                continue
                
            actions = self.normalize_actions(statement.get('Action', []))
            conditions = statement.get('Condition', {})
            
            mfa_present = False
            # Check for aws:MultiFactorAuthPresent or aws:MfaAuth
            for cond_type, cond_values in conditions.items():
                for key in cond_values:
                    if 'aws:MultiFactorAuthPresent' in key or 'aws:MfaAuth' in key:
                        # We assume if the key is present, it's being enforced (simplified)
                        # A deeper check would verify the value is 'true' and operator is 'Bool'
                        mfa_present = True
            
            if not mfa_present:
                for action in actions:
                    if action in sensitive_actions or action == '*':
                        self.findings.append({
                            'severity': 'MEDIUM',
                            'check': 'mfa_enforcement',
                            'issue': f"Sensitive action {action} does not enforce MFA",
                            'impact': "High-impact actions can be performed without second factor",
                            'action': action,
                            'recommendation': {
                                'fix': "Add Condition for aws:MultiFactorAuthPresent",
                            }
                        })

    def check_cross_account_access(self):
        """Detect external AWS account access"""
        for statement in self.policy.get('Statement', []):
            if statement.get('Effect') == 'Allow':
                principal = statement.get('Principal', {})
                
                # Check for external AWS accounts
                if isinstance(principal, dict):
                    aws_principals = principal.get('AWS', [])
                    if isinstance(aws_principals, str):
                        aws_principals = [aws_principals]
                    
                    for arn in aws_principals:
                        # Check if ARN is from different account
                        if 'arn:aws:iam::' in arn:
                            try:
                                account_id = arn.split(':')[4]
                                if account_id != '123456789012':  # Your account
                                    self.findings.append({
                                        'severity': 'HIGH',
                                        'check': 'cross_account_access',
                                        'issue': f'Policy allows access from external account {account_id}',
                                        'principal': arn,
                                        'impact': 'External account can assume role or access resources',
                                        'recommendation': {
                                            'fix': 'Verify trust relationship with external account. Add ExternalId condition for enhanced security.'
                                        }
                                    })
                            except IndexError:
                                pass # Malformed ARN
                
                # Check for wildcard principals (Public access)
                if principal == '*' or (isinstance(principal, dict) and principal.get('AWS') == '*'):
                    self.findings.append({
                        'severity': 'CRITICAL',
                        'check': 'public_access',
                        'issue': 'Policy grants public access (Principal: *)',
                        'impact': 'Anyone on the internet can access this resource',
                        'recommendation': {
                            'fix': 'Restrict Principal to specific AWS accounts or services'
                        }
                    })

    def check_s3_permissions(self):
        """Audit S3 bucket policies for security issues"""
        s3_dangerous_actions = [
            's3:GetObject', 's3:PutObject', 's3:DeleteObject',
            's3:GetBucketPolicy', 's3:PutBucketPolicy',
            's3:DeleteBucket', 's3:PutBucketAcl'
        ]
        
        for statement in self.policy.get('Statement', []):
            if statement.get('Effect') == 'Allow':
                actions = self.normalize_actions(statement.get('Action', []))
                resource = statement.get('Resource', '')
                principal = statement.get('Principal', {})
                
                # Check for public S3 access
                if principal == '*' or (isinstance(principal, dict) and principal.get('AWS') == '*'):
                    for action in actions:
                        if any(s3_action in action for s3_action in s3_dangerous_actions):
                            self.findings.append({
                                'severity': 'CRITICAL',
                                'check': 's3_public_access',
                                'issue': f'S3 bucket allows public {action}',
                                'resource': resource,
                                'impact': 'Data breach risk - bucket is publicly accessible',
                                'recommendation': {
                                    'fix': 'Remove public access. Use AWS PrivateLink or VPC endpoints. Enable S3 Block Public Access.'
                                }
                            })
                
                # Check for missing encryption requirements
                if any('s3:PutObject' in action for action in actions):
                    condition = statement.get('Condition', {})
                    if 'StringEquals' not in condition or 's3:x-amz-server-side-encryption' not in str(condition):
                        self.findings.append({
                            'severity': 'MEDIUM',
                            'check': 's3_encryption',
                            'issue': 'S3 PutObject allowed without encryption requirement',
                            'recommendation': {
                                'fix': 'Add condition: {"StringEquals": {"s3:x-amz-server-side-encryption": "AES256"}}'
                            }
                        })

    def check_condition_keys(self):
        """Validate security-enhancing condition keys"""
        for statement in self.policy.get('Statement', []):
            if statement.get('Effect') == 'Allow':
                condition = statement.get('Condition', {})
                actions = self.normalize_actions(statement.get('Action', []))
                
                # Check for IP restrictions on sensitive actions
                sensitive_actions = ['iam:*', 's3:DeleteBucket', 'ec2:TerminateInstances']
                # Check if any action matches sensitive pattern
                is_sensitive = False
                for action in actions:
                    for sensitive in sensitive_actions:
                        if sensitive.endswith('*'):
                            if action.startswith(sensitive[:-1]):
                                is_sensitive = True
                        elif action == sensitive:
                            is_sensitive = True
                
                if is_sensitive:
                    if not condition or 'IpAddress' not in str(condition):
                        self.findings.append({
                            'severity': 'LOW',
                            'check': 'missing_ip_restriction',
                            'issue': 'Sensitive actions allowed from any IP address',
                            'recommendation': {
                                'fix': 'Add IP restriction: {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}'
                            }
                        })
                
                # Check for time-based access controls
                if 'DateGreaterThan' in condition or 'DateLessThan' in condition:
                    self.findings.append({
                        'severity': 'INFO',
                        'check': 'time_based_access',
                        'issue': 'Policy uses time-based access control (good practice)',
                        'impact': 'Positive - limits access to specific time windows',
                        'recommendation': {
                            'fix': 'N/A - Good practice'
                        }
                    })

    def rank_findings(self):
        """Sort findings by severity."""
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
        self.findings.sort(key=lambda x: severity_order.get(x.get('severity', 'LOW'), 3))
        return self.findings

    @staticmethod
    def generate_report(findings: List[Dict[str, Any]], output_format='json', output_file='report.html'):
        if output_format == 'json':
            return json.dumps(findings, indent=2)
        else:
            env = Environment(loader=FileSystemLoader('templates'))
            template = env.get_template('report_template.html')
            
            stats = {
                'CRITICAL': len([f for f in findings if f['severity'] == 'CRITICAL']),
                'HIGH': len([f for f in findings if f['severity'] == 'HIGH']),
                'MEDIUM': len([f for f in findings if f['severity'] == 'MEDIUM']),
                'LOW': len([f for f in findings if f['severity'] == 'LOW']),
            }
            
            return template.render(findings=findings, stats=stats)

def main():
    parser = argparse.ArgumentParser(description='IAM Policy Security Analyzer')
    parser.add_argument('--policy', help='Path to IAM policy file')
    parser.add_argument('--dir', help='Path to directory of IAM policies')
    parser.add_argument('--output', help='Output file for report')
    parser.add_argument('--format', choices=['json', 'html'], default='json', help='Output format')
    
    args = parser.parse_args()
    
    all_findings = []
    
    if args.policy:
        analyzer = IAMPolicyAnalyzer(args.policy)
        findings = analyzer.analyze()
        all_findings.extend(findings)
    elif args.dir:
        if os.path.isdir(args.dir):
            for filename in os.listdir(args.dir):
                if filename.endswith('.json'):
                    path = os.path.join(args.dir, filename)
                    analyzer = IAMPolicyAnalyzer(path)
                    findings = analyzer.analyze()
                    all_findings.extend(findings)
    
    if args.output:
        content = IAMPolicyAnalyzer.generate_report(all_findings, args.format, args.output)
        
        with open(args.output, 'w') as f:
            f.write(content)
        print(f"Report written to {args.output}")
    else:
        # Print colored output to console
        severity_colors = {
            'CRITICAL': Fore.RED + Style.BRIGHT,
            'HIGH': Fore.RED,
            'MEDIUM': Fore.YELLOW,
            'LOW': Fore.BLUE,
            'INFO': Fore.GREEN
        }
        
        print(f"\n{Style.BRIGHT}IAM Policy Security Analysis Report{Style.RESET_ALL}")
        print("=" * 40)
        
        if not all_findings:
            print(f"{Fore.GREEN}No security issues found!{Style.RESET_ALL}")
        
        for finding in all_findings:
            severity = finding.get('severity', 'LOW')
            color = severity_colors.get(severity, Fore.WHITE)
            
            print(f"\n[{color}{severity}{Style.RESET_ALL}] {finding.get('check')}")
            print(f"Issue: {finding.get('issue', finding.get('type'))}")
            print(f"Resource: {finding.get('resource', 'N/A')}")
            print(f"Action: {finding.get('action', 'N/A')}")
            print(f"Recommendation: {finding.get('recommendation', {}).get('fix', 'N/A')}")

if __name__ == '__main__':
    main()