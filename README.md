# IAM Policy Security Analyzer

![Python Version](https://img.shields.io/badge/python-3.9+-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Test Status](https://img.shields.io/badge/tests-passing-brightgreen)
![Security Checks](https://img.shields.io/badge/checks-8-orange)

![GIF](/Screenshots/Recording%202025-12-02%20111724.gif)
## Abstract
The IAM Policy Security Analyzer is an automated security audit tool designed to identify misconfigurations, overly permissive access controls, and potential privilege escalation vulnerabilities in AWS Identity and Access Management (IAM) policies.

## Features
- **Wildcard Resource Detection**: Identifies policies using `*` in Resources with sensitive actions.
- **Privilege Escalation Analysis**: Detects 15+ known privilege escalation vectors (e.g., `iam:AttachUserPolicy`).
- **MFA Enforcement Validation**: Checks if sensitive operations require Multi-Factor Authentication.
- **Cross-Account Access**: Detects trust relationships with external AWS accounts and public access.
- **S3 Security Audit**: Checks for public bucket access and missing server-side encryption.
- **Condition Key Validation**: Verifies IP restrictions on sensitive actions and checks for time-based access controls.
- **Enhanced Reporting**: Generates HTML reports with Security Score, Risk Dashboard, and detailed remediation steps.
- **Severity Ranking**: Categorizes findings into Critical, High, Medium, and Low.

## Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/Alchemist501/IAM-Policy-Security-Analyser.git
   cd IAM-Policy-Security-Analyser
   ```

2. **Set up Virtual Environment**
   It is recommended to run this tool in an isolated environment.
   ```powershell
   # Create virtual environment
   python -m venv venv

   # Activate virtual environment (Windows)
   .\venv\Scripts\activate
   ```

3. **Install Dependencies**
   ```bash
   pip install -r requirements.txt
   ```

## Usage

You can run the analyzer directly using the python executable in your virtual environment.

### 1. Analyze a Directory of Policies
Scan all JSON policy files in a directory and see color-coded output in the terminal:
```powershell
.\venv\Scripts\python analyzer.py --dir ./policies
```
![Screenshot](/Screenshots/Screenshot%202025-12-02%20111114.jpg)

### 2. Analyze a Single Policy
```powershell
.\venv\Scripts\python analyzer.py --policy policies/vulnerable_admin.json
```
![Screenshot](/Screenshots/Image2.jpg)

### 3. Generate an HTML Report
Create a visual dashboard of the findings:
```powershell
.\venv\Scripts\python analyzer.py --dir ./policies --output report.html --format html
```
![image](/Screenshots/Image3.jpg)
### 4. Generate a JSON Report
Useful for CI/CD integrations:
```powershell
.\venv\Scripts\python analyzer.py --dir ./policies --output report.json --format json
```
![image](/Screenshots/Image4.jpg)
## Testing

Run the automated test suite to verify the analyzer's functionality:
```powershell
.\venv\Scripts\python -m pytest
```
## Use Cases

- **Security Audits**: Automated policy review for compliance
- **CI/CD Integration**: Block deployments with critical findings
- **Training**: Demonstrate IAM vulnerabilities to security teams
- **Incident Response**: Quickly identify compromised policies

## Future Enhancements

- [ ] AWS Organizations integration (scan all accounts automatically)
- [ ] Terraform/CloudFormation remediation automation (auto-fix vulnerabilities)
- [ ] SCP (Service Control Policy) analysis support
- [ ] Historical policy change tracking and diff analysis
- [ ] Integration with AWS Security Hub


## References

- [AWS IAM Best Practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
- [CIS AWS Foundations Benchmark](https://www.cisecurity.org/benchmark/amazon_web_services)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)