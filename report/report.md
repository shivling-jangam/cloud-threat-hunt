# Cloud Threat Hunt: AWS CloudTrail

## 1. Summary
2900 CloudTrail events from 2023-07-10 11:42:18 UTC to 2023-07-10 12:37:50 UTC were hunted with 8 hypotheses. 8 hunts returned hits. 2

## 2. Scope and data
- Data source: Invictus IR Sigma-AWS CloudTrail dataset (MIT license)
- Files read: 55 | Events: 2900 | Identities: 16 | Source IPs: 16
- Time range: 2023-07-10 11:42:18 UTC to 2023-07-10 12:37:50 UTC
- Analyst: SHIVLING JANGAM | Report date: 2026-12-17
- Privacy: account IDs and access key IDs are hidden, and the last octet of IPv4 addresses is replaced with x.

## 3. Method
Each hunt starts with a hypothesis about attacker behaviour, is translated into a query on CloudTrail fields (event name, identity, source IP, user agent, error code), and is mapped to MITRE ATT&CK. Hits are leads that the analyst reviews.

## 4. Hunt results
| ID | Hunt | ATT&CK | Hits | Analyst verdict |
|---|---|---|---|---|
| H1 | Logging tampered with | T1562.008 | 8 | Confirmed |
| H2 | New credentials or accounts created | T1098.001 / T1136.003 | 8 | Needs review |
| H3 | Permissions increased | T1098.003 | 12 | Needs review |
| H4 | Secrets read | T1555.006 | 147 | Confirmed |
| H5 | Discovery burst | T1580 | 1948 | Needs review |
| H6 | Offensive-tool user agent | T1078.004 | 214 | Confirmed |
| H7 | Compute created | T1578.002 | 8 | Confirmed |
| H8 | Permission probing (access denied burst) | T1580 | 54 | Needs review |

## 5. Findings by hunt
### H1: Logging tampered with
- Hypothesis: An attacker tried to hide their activity by stopping, deleting or changing CloudTrail logging.
- Logic: eventName is StopLogging, DeleteTrail, UpdateTrail or PutEventSelectors
- ATT&CK: T1562.008 (Impair Defenses: Disable or Modify Cloud Logs)
- Hits: 8 (first 2023-07-10 11:59:02 UTC, last 2023-07-10 12:08:04 UTC)
- Top identities: arn:aws:iam::************:user/bert-jan (8)
- Top source IPs: 192.168.10.x (8)
- Verdict: Confirmed
- Analyst notes: 2

### H2: New credentials or accounts created
- Hypothesis: An attacker created access keys, passwords or users to keep access to the account.
- Logic: eventName is CreateAccessKey, CreateLoginProfile, UpdateLoginProfile or CreateUser
- ATT&CK: T1098.001 / T1136.003 (Additional Cloud Credentials / Create Cloud Account)
- Hits: 8 (first 2023-07-10 12:23:05 UTC, last 2023-07-10 12:25:04 UTC)
- Top identities: arn:aws:iam::************:user/bert-jan (8)
- Top source IPs: 192.168.10.x (8)
- Verdict: Needs review
- Analyst notes: 2

### H3: Permissions increased
- Hypothesis: An attacker attached or changed policies, or added a user to a group, to gain more privileges.
- Logic: eventName is an Attach/Put policy call, CreatePolicyVersion, SetDefaultPolicyVersion or AddUserToGroup
- ATT&CK: T1098.003 (Account Manipulation: Additional Cloud Roles)
- Hits: 12 (first 2023-07-10 11:54:39 UTC, last 2023-07-10 12:24:49 UTC)
- Top identities: arn:aws:iam::************:user/bert-jan (12)
- Top source IPs: 192.168.10.x (12)
- Verdict: Needs review
- Analyst notes: 4

### H4: Secrets read
- Hypothesis: An attacker read secrets or parameters from the cloud secret stores.
- Logic: eventName is GetSecretValue, GetParameter, GetParameters or GetParametersByPath
- ATT&CK: T1555.006 (Credentials from Password Stores: Cloud Secrets Management Stores)
- Hits: 147 (first 2023-07-10 11:57:50 UTC, last 2023-07-10 12:08:04 UTC)
- Top identities: arn:aws:iam::************:user/bert-jan (147)
- Top source IPs: 192.168.10.x (147)
- Verdict: Confirmed
- Analyst notes: 0

### H5: Discovery burst
- Hypothesis: An attacker listed many different resources in a short time to map the environment.
- Logic: one identity makes List/Describe/Get calls of many different names inside 10 minutes (threshold set at run time)
- ATT&CK: T1580 (Cloud Infrastructure Discovery)
- Hits: 1948 (first 2023-07-10 11:42:18 UTC, last 2023-07-10 12:29:48 UTC)
- Top identities: arn:aws:iam::************:user/bert-jan (1866), arn:aws:iam::************:user/benjamin (82)
- Top source IPs: 192.168.10.x (1577), 10.8.8.x (273), 10.248.16.x (76), health.amazonaws.com (14), AWS Internal (6)
- Verdict: Needs review
- Analyst notes: 0

### H6: Offensive-tool user agent
- Hypothesis: API calls were made by a known attack or scanning tool rather than a person or normal application.
- Logic: userAgent contains pacu, stratus-red-team, kali, nmap, cloudfox or similar tool names
- ATT&CK: T1078.004 (Valid Accounts: Cloud Accounts (supporting indicator))
- Hits: 214 (first 2023-07-10 11:54:33 UTC, last 2023-07-10 12:28:24 UTC)
- Top identities: arn:aws:iam::************:user/bert-jan (166), arn:aws:sts::************:assumed-role/stratus-red-team-ec2-get-password-data-role/aws-go-sdk-1688990082523310002 (29), arn:aws:sts::************:assumed-role/stratus-red-team-get-usr-data-role/aws-go-sdk-1688990565286187801 (15), arn:aws:sts::************:assumed-role/stratus-red-team-leave-org-role/aws-go-sdk-1688990515440126480 (1), arn:aws:sts::************:assumed-role/stratus-red-team-ec2lui-role-pcccexdthk/aws-go-sdk-1688990797103471741 (1)
- Top source IPs: 192.168.10.x (214)
- Verdict: Confirmed
- Analyst notes: 2

### H7: Compute created
- Hypothesis: An attacker launched instances or created key pairs, for example to run their own tools or mine crypto.
- Logic: eventName is RunInstances, CreateKeyPair or ImportKeyPair
- ATT&CK: T1578.002 (Modify Cloud Compute Infrastructure: Create Cloud Instance)
- Hits: 8 (first 2023-07-10 11:55:16 UTC, last 2023-07-10 12:09:31 UTC)
- Top identities: arn:aws:iam::************:user/bert-jan (6), arn:aws:sts::************:assumed-role/stratus-red-team-ec2lui-role-pcccexdthk/aws-go-sdk-1688990797103471741 (1), arn:aws:sts::************:assumed-role/stratus-red-team-ec2lui-role-wuzemnoeqa/aws-go-sdk-1688990966084647983 (1)
- Top source IPs: 192.168.10.x (8)
- Verdict: Confirmed
- Analyst notes: 2

### H8: Permission probing (access denied burst)
- Hypothesis: An attacker tried many actions they were not allowed to do, testing what their stolen identity can access.
- Logic: one identity gets many AccessDenied/Unauthorized errors inside 10 minutes (threshold set at run time)
- ATT&CK: T1580 (Cloud Infrastructure Discovery (supporting indicator))
- Hits: 54 (first 2023-07-10 11:54:47 UTC, last 2023-07-10 12:09:27 UTC)
- Top identities: arn:aws:sts::************:assumed-role/stratus-red-team-ec2-get-password-data-role/aws-go-sdk-1688990082523310002 (29), arn:aws:sts::************:assumed-role/stratus-red-team-get-usr-data-role/aws-go-sdk-1688990565286187801 (15), arn:aws:iam::************:user/bert-jan (10)
- Top source IPs: 192.168.10.x (54)
- Verdict: Needs review
- Analyst notes: 2

## 6. ATT&CK coverage
| Technique | Name | Hunt | Hits |
|---|---|---|---|
| T1562.008 | Impair Defenses: Disable or Modify Cloud Logs | H1 | 8 |
| T1098.001 / T1136.003 | Additional Cloud Credentials / Create Cloud Account | H2 | 8 |
| T1098.003 | Account Manipulation: Additional Cloud Roles | H3 | 12 |
| T1555.006 | Credentials from Password Stores: Cloud Secrets Management Stores | H4 | 147 |
| T1580 | Cloud Infrastructure Discovery | H5 | 1948 |
| T1078.004 | Valid Accounts: Cloud Accounts (supporting indicator) | H6 | 214 |
| T1578.002 | Modify Cloud Compute Infrastructure: Create Cloud Instance | H7 | 8 |
| T1580 | Cloud Infrastructure Discovery (supporting indicator) | H8 | 54 |

## 7. Recommendations
- Alert immediately on StopLogging, DeleteTrail, UpdateTrail and PutEventSelectors
- Alert on CreateAccessKey, CreateUser and policy attachments, especially outside change windows
- Prefer short-lived credentials and require MFA for sensitive IAM actions
- Alert on discovery bursts and repeated AccessDenied errors from one identity
- Store logs in a separate, write-protected location with log file validation enabled
- Apply least privilege so one stolen identity cannot read secrets or launch compute

## 8. Limitations
- Hits are leads, not confirmed incidents. Thresholds are starting points and need tuning on real data
- Only CloudTrail management events were hunted. Data events (such as S3 object reads) are not included
- Public attack datasets contain simulated attacks, so hits are expected and false-positive rates are not representative of a real environment

## 9. Lessons learned
- A hunt is hypothesis, data, query, result and decision, in that order
- Several weak signals on the same identity (discovery, denied calls, tool user agent) together are stronger than any one alone
- Masking identifiers before publishing keeps a portfolio project safe
