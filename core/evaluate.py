"""Compare detections with the generator's answer key (precision / recall)."""


def evaluate(incidents, truth):
    """truth: list of {"scenario", "malicious", "source_ip", ...} from ground_truth.json."""
    bad_ips = {t["source_ip"] for t in truth if t["malicious"]}
    good_ips = {t["source_ip"] for t in truth if not t["malicious"]}
    detected = {ip for ip in bad_ips if any(ip in i["source_ips"] for i in incidents)}
    tp_incidents = fp = 0
    for inc in incidents:
        ips = set(inc["source_ips"])
        if ips & bad_ips:
            tp_incidents += 1
        elif ips & good_ips and inc["severity"] == "Low":
            continue                       # benign activity correctly kept at Low
        else:
            fp += 1
    precision = tp_incidents / (tp_incidents + fp) if tp_incidents + fp else 0.0
    recall = len(detected) / len(bad_ips) if bad_ips else 0.0
    return {"malicious_scenarios": len(bad_ips), "detected": len(detected),
            "missed": sorted(bad_ips - detected), "false_positives": fp,
            "precision": round(precision, 3), "recall": round(recall, 3)}
