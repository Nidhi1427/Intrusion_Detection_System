"""Case-level binary classification metrics for labeled evaluation."""
def evaluate(cases):
    counts = {"tp": 0, "tn": 0, "fp": 0, "fn": 0}
    categories = {}
    latencies = []
    for case in cases:
        actual, detected = case["malicious"], case["alert"]
        if not isinstance(actual, bool) or not isinstance(detected, bool):
            raise ValueError("malicious and alert must be JSON booleans")
        key = "tp" if actual and detected else "fn" if actual else "fp" if detected else "tn"
        counts[key] += 1
        if actual:
            category = case.get("category", "unspecified")
            item = categories.setdefault(category, {"detected": 0, "total": 0})
            item["total"] += 1
            item["detected"] += int(detected)
        if actual and detected and case.get("latency_seconds") is not None:
            latencies.append(float(case["latency_seconds"]))
    tp, tn, fp, fn = (counts[k] for k in ("tp", "tn", "fp", "fn"))
    div = lambda a, b: a / b if b else None
    precision, recall = div(tp, tp + fp), div(tp, tp + fn)
    counts.update(precision=precision, recall=recall, f1=div(2 * tp, 2 * tp + fp + fn),
                  false_positive_rate=div(fp, fp + tn), alert_count=sum(bool(c["alert"]) for c in cases),
                  mean_latency_seconds=div(sum(latencies), len(latencies)),
                  detection_rate_by_category={k: div(v["detected"], v["total"]) for k, v in categories.items()})
    return counts
