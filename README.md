# Cloud Threat Hunt: AWS CloudTrail 

**Live demo:** (https://cloud-threat-hunt-dsaycljntmst4x4zhts4oi.streamlit.app)

Hypothesis-driven threat hunting on public AWS CloudTrail attack logs. Eight hunts are mapped to MITRE ATT&CK
(cloud). Results are shown in a Streamlit dashboard and a written hunt report.

## Hunts
| ID | Hypothesis | ATT&CK |
|---|---|---|
| H1 | Logging was tampered with | T1562.008 |
| H2 | New credentials or accounts were created | T1098.001 / T1136.003 |
| H3 | Permissions were increased | T1098.003 |
| H4 | Secrets were read | T1555.006 |
| H5 | Discovery burst | T1580 |
| H6 | Offensive-tool user agent | T1078.004 (supporting) |
| H7 | Compute was created | T1578.002 |
| H8 | Permission probing (AccessDenied burst) | T1580 (supporting) |

## Data
Invictus IR Sigma-AWS CloudTrail dataset (MIT license): https://github.com/invictus-ir/Sigma-AWS
The raw logs are NOT stored in this repo. Only masked results are included (account IDs, access key IDs and the last
octet of IPv4 addresses are hidden).

## Run it
```
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python hunt.py --sample                      # demo with synthetic data
python hunt.py --data PATH/TO/CloudTrail     # real run
python make_report.py && python make_pdf.py  # report
streamlit run app.py                         # dashboard
pytest                                       # tests
```

## Limitations
Hits are leads, not confirmed incidents. The dataset contains simulated attacks, so hits are expected. Only management
events are hunted.
