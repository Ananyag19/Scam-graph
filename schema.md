# Data Contracts
- `data/nodes.json`: list of `{"id": str, "type": "domain"|"ip"|"upi"|"phone"|"cert"|"kit_hash"|"analytics_id", "value": str, "first_seen": str}`
- `data/edges.json`: list of `{"source": str, "target": str, "relation": str, "strength": "strong"|"medium"|"weak", "evidence": str}`
- `data/businesses.json`: list of `{"name": str, "cin": str|None, "gstin": str|None, "sebi_reg": str|None, "status": "Active"|"Closed"|"Not Found", "official_domain": str|None, "official_upi": str|None, "notes": str}`
- `data/answer_key.json`: `{"indicator_to_campaign": {"<node_id>": "<campaign_id>"}, "campaigns": {"<campaign_id>": {"name": str, "scam_type": str}}}`