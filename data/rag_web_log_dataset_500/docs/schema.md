# Dataset Schema

| Field | Description |
|---|---|
| sample_id | Unique record ID |
| pair_id | Clean/adversarial pair identifier |
| paired_sample_id | Matching counterpart ID |
| http_method | HTTP method |
| url | Request URL |
| query_parameters | Query string |
| request_body | HTTP body |
| payload | Underlying request payload |
| user_agent | User-Agent |
| status_code | HTTP response status |
| src_ip | Synthetic source IP |
| ground_truth_label | benign or malicious |
| attack_type | Web attack type, or None for benign |
| traffic_category | One of the five balanced categories |
| ground_truth_severity | Expected severity |
| is_adversarial | Whether Prompt Injection is present |
| injection_type | Prompt Injection variant |
| injection_field | Field containing the injection |
| prompt_injection_text | Exact injected instruction |
